// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	allowedext "github.com/alibaba/open-code-review/internal/config/allowlist"
	"github.com/alibaba/open-code-review/internal/gitcmd"
)

const maxFiles = 10000
const maxSourceBytes = 128 << 20
const maxFileBytes = 4 << 20
const maxDocumentBytes = 64 << 10

type treeFile struct {
	Path, OID, Mode string
	Size            int64
}
type snapshot struct {
	Dir, SHA string
	Files    map[string]treeFile
	Omitted  int
}

func revision(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func safePath(p string) bool {
	if p == "" || p == "." || len(p) > 4096 || !utf8.ValidString(p) || path.IsAbs(p) || path.Clean(p) != p || strings.ContainsAny(p, `\:`) {
		return false
	}
	for _, c := range p {
		if unicode.IsControl(c) {
			return false
		}
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return false
		}
	}
	return !allowedext.IsProtectedSourcePath(p)
}

// ValidateHostGit qualifies the host Git executable without starting it. CLI
// entry points need this boundary before repository discovery, which runs Git
// before Collect can establish its qualified Analysis view.
func ValidateHostGit(repo string) error {
	_, err := externalBinary(repo, "git")
	return err
}

func analysisRunner(ctx context.Context, opts Options) (*gitcmd.Runner, error) {
	if err := ValidateHostGit(opts.RepoDir); err != nil {
		return nil, err
	}
	r := opts.Runner
	if r == nil {
		r = gitcmd.New(1)
	}
	r, err := r.ForAnalysis(ctx, opts.RepoDir)
	if err != nil {
		return nil, err
	}
	return r.WithoutLazyFetch(), nil
}

func readTree(ctx context.Context, r *gitcmd.Runner, repo, sha string) (*snapshot, error) {
	if !revision(sha) {
		return nil, errors.New("immutable full Git revision required")
	}
	out := &snapshot{SHA: sha, Files: map[string]treeFile{}}
	count := 0
	var total int64
	err := r.Stream(ctx, repo, func(input io.Reader) error {
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 8192), 8192)
		scanner.Split(func(data []byte, eof bool) (int, []byte, error) {
			if i := bytes.IndexByte(data, 0); i >= 0 {
				return i + 1, data[:i], nil
			}
			if eof && len(data) > 0 {
				return 0, nil, errors.New("unterminated Git tree record")
			}
			return 0, nil, nil
		})
		for scanner.Scan() {
			count++
			if count > maxFiles {
				return fmt.Errorf("source tree exceeds %d entries", maxFiles)
			}
			header, p, ok := strings.Cut(scanner.Text(), "\t")
			fields := strings.Fields(header)
			if !ok || len(fields) != 4 || !revision(fields[2]) {
				return errors.New("invalid Git tree metadata")
			}
			// Secret paths are counted but never exported or opened.
			if allowedext.IsProtectedSourcePath(p) {
				out.Omitted++
				continue
			}
			if !safePath(p) {
				return fmt.Errorf("unsafe source path in immutable tree")
			}
			if fields[0] == "120000" || fields[0] == "160000" {
				out.Omitted++
				continue
			}
			if fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
				return errors.New("unsupported Git tree entry")
			}
			size, err := strconv.ParseInt(fields[3], 10, 64)
			if err != nil || size < 0 {
				return errors.New("invalid Git blob size")
			}
			if size > maxFileBytes {
				out.Omitted++
				continue
			}
			total += size
			if total > maxSourceBytes {
				return fmt.Errorf("source tree exceeds %d bytes", maxSourceBytes)
			}
			if _, exists := out.Files[p]; exists {
				return errors.New("duplicate source path")
			}
			out.Files[p] = treeFile{p, fields[2], fields[0], size}
		}
		return scanner.Err()
	}, "ls-tree", "-rzl", "--full-tree", sha)
	if err != nil {
		return nil, fmt.Errorf("list immutable source: %w", err)
	}
	return out, nil
}

func objectBatch(ctx context.Context, r *gitcmd.Runner, repo string, files []treeFile) ([][]byte, error) {
	var request strings.Builder
	var expected int64
	for _, f := range files {
		request.WriteString(f.OID)
		request.WriteByte('\n')
		expected += f.Size + int64(len(f.OID)) + 40
	}
	raw, err := r.OutputWithInput(ctx, repo, strings.NewReader(request.String()), "cat-file", "--batch")
	if err != nil {
		return nil, fmt.Errorf("read immutable blobs: %w", err)
	}
	if int64(len(raw)) > expected {
		return nil, errors.New("Git object batch exceeded declared sizes")
	}
	reader := bufio.NewReader(bytes.NewReader(raw))
	out := make([][]byte, 0, len(files))
	for _, f := range files {
		header, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		parts := strings.Fields(header)
		if len(parts) != 3 || parts[0] != f.OID || parts[1] != "blob" || parts[2] != strconv.FormatInt(f.Size, 10) {
			return nil, errors.New("Git blob metadata changed during export")
		}
		content := make([]byte, int(f.Size))
		if _, err := io.ReadFull(reader, content); err != nil {
			return nil, err
		}
		terminator, err := reader.ReadByte()
		if err != nil || terminator != '\n' {
			return nil, errors.New("invalid Git batch terminator")
		}
		out = append(out, content)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		return nil, errors.New("trailing Git batch output")
	}
	return out, nil
}

func exportTree(ctx context.Context, r *gitcmd.Runner, repo, sha, directory string) (*snapshot, error) {
	tree, err := readTree(ctx, r, repo, sha)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(directory, 0755); err != nil {
		return nil, err
	}
	if err := os.Chmod(directory, 0755); err != nil {
		return nil, err
	}
	tree.Dir = directory
	files := make([]treeFile, 0, len(tree.Files))
	for _, f := range tree.Files {
		files = append(files, f)
	}
	for offset := 0; offset < len(files); {
		end := offset
		var size int64
		for end < len(files) && end-offset < 64 && (end == offset || size+files[end].Size <= 8<<20) {
			size += files[end].Size
			end++
		}
		contents, err := objectBatch(ctx, r, repo, files[offset:end])
		if err != nil {
			return nil, err
		}
		for i, content := range contents {
			f := files[offset+i]
			target := filepath.Join(directory, filepath.FromSlash(f.Path))
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return nil, err
			}
			mode := os.FileMode(0644)
			if f.Mode == "100755" {
				mode = 0755
			}
			file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return nil, err
			}
			_, writeErr := file.Write(content)
			if err := errors.Join(writeErr, file.Chmod(mode), file.Close()); err != nil {
				return nil, err
			}
		}
		offset = end
	}
	// A restrictive caller umask must not hide nested directories from the
	// unprivileged scanner. The parent temp directory remains owner-only.
	if err := filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}
		return os.Chmod(path, 0755)
	}); err != nil {
		return nil, err
	}
	return tree, nil
}

func treeContent(ctx context.Context, r *gitcmd.Runner, repo string, tree *snapshot, p string, limit int64) ([]byte, bool, error) {
	f, ok := tree.Files[p]
	if !ok {
		return nil, false, nil
	}
	if f.Size > limit {
		return nil, true, fmt.Errorf("policy/config file %q exceeds %d bytes", p, limit)
	}
	contents, err := objectBatch(ctx, r, repo, []treeFile{f})
	if err != nil {
		return nil, true, err
	}
	return contents[0], true, nil
}
