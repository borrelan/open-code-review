// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alibaba/open-code-review/internal/config/allowlist"
	"github.com/alibaba/open-code-review/internal/pathutil"
)

const (
	astInputBytes   = 2 << 20
	astOutputBytes  = 2 << 20
	astStderrBytes  = 8 << 10
	astPatternBytes = 4096
	astResultBytes  = 64 << 10
)

// ASTSearchError separates unsupported inputs and unavailable tooling from a clean search miss.
type ASTSearchError struct {
	Kind    string
	message string
	cause   error
}

func (err *ASTSearchError) Error() string { return "ast_search: " + err.message }
func (err *ASTSearchError) Unwrap() error { return err.cause }

func astError(kind, message string, cause error) error {
	return &ASTSearchError{Kind: kind, message: message, cause: cause}
}

type ASTSearchProvider struct {
	FileReader *FileReader
	Access     *CodeAccess
}

func NewASTSearch(reader *FileReader) *ASTSearchProvider {
	return &ASTSearchProvider{FileReader: reader}
}
func (provider *ASTSearchProvider) Tool() Tool { return ASTSearch }

func astSearchBinary(repoDir string) (string, error) {
	if strings.TrimSpace(repoDir) == "" {
		return "", astError("unavailable", "ast-grep requires an explicit repository scope", nil)
	}
	repo, err := pathutil.CanonicalPath(repoDir)
	if err != nil {
		return "", astError("unavailable", "cannot resolve ast-grep repository scope", err)
	}
	info, err := os.Stat(repo)
	if err != nil || !info.IsDir() {
		return "", astError("unavailable", "ast-grep repository scope is not a directory", err)
	}
	binary, err := exec.LookPath("ast-grep")
	if err != nil {
		return "", astError("unavailable", "ast-grep is unavailable", err)
	}
	// Keep the selected filename intact: an in-repository symlink to a global binary is still untrusted.
	parent, err := pathutil.CanonicalPath(filepath.Dir(binary))
	if err != nil {
		return "", astError("unavailable", "cannot resolve ast-grep executable", err)
	}
	selected := filepath.Join(parent, filepath.Base(binary))
	if pathutil.WithinBase(repo, selected) {
		return "", astError("unavailable", "repository-local ast-grep executables are unavailable", nil)
	}
	target, err := pathutil.CanonicalPath(selected)
	if err != nil {
		return "", astError("unavailable", "cannot resolve ast-grep executable target", err)
	}
	if pathutil.WithinBase(repo, target) {
		return "", astError("unavailable", "repository-local ast-grep executable targets are unavailable", nil)
	}
	return target, nil
}

func ASTSearchAvailable(repoDir string) bool { _, err := astSearchBinary(repoDir); return err == nil }

func (provider *ASTSearchProvider) Execute(ctx context.Context, args map[string]any) (string, error) {
	return provider.Access.execute(ctx, args, provider.FileReader, func(reader *FileReader) (string, error) {
		return provider.execute(ctx, args, reader)
	})
}

func astSafePath(filePath string) bool {
	lower := strings.ToLower(filePath)
	if !fs.ValidPath(filePath) || !filepath.IsLocal(filePath) || filePath == "." || strings.ContainsAny(filePath, "\\:") || strings.ContainsFunc(filePath, unicode.IsControl) || allowedext.IsSecretPath(filePath) {
		return false
	}
	for _, component := range strings.Split(lower, "/") {
		if component == ".git" {
			return false
		}
	}
	return true
}

func (provider *ASTSearchProvider) execute(parent context.Context, args map[string]any, reader *FileReader) (string, error) {
	filePath, _ := args["file_path"].(string)
	if !astSafePath(filePath) {
		return "", astError("input", "file_path is unavailable or outside the permitted code scope", nil)
	}
	language, _ := args["language"].(string)
	if strings.TrimSpace(language) == "" || len(language) > 64 || !utf8.ValidString(language) || strings.ContainsFunc(language, unicode.IsControl) {
		return "", astError("language", "language must be nonblank, at most 64 bytes and contain no control characters", nil)
	}
	pattern, _ := args["pattern"].(string)
	if strings.TrimSpace(pattern) == "" || len(pattern) > astPatternBytes || !utf8.ValidString(pattern) || strings.ContainsRune(pattern, 0) {
		return "", astError("pattern", "pattern must be nonblank UTF-8, contain no NUL and use at most 4096 bytes", nil)
	}
	ctx, cancel := context.WithTimeout(parent, gitGrepTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if reader == nil {
		return "", astError("input", "file reader is unavailable", nil)
	}
	// FileReader owns revision and omission checks; this bound applies after its complete read.
	source, err := reader.Read(ctx, filePath)
	if err != nil {
		return "", astError("input", err.Error(), err)
	}
	if len(source) > astInputBytes {
		return "", astError("input", "file exceeds the 2 MiB AST input limit (checked after FileReader.Read)", nil)
	}
	if !utf8.ValidString(source) {
		return "", astError("input", "non-UTF-8 AST input is unsupported", nil)
	}
	binary, err := astSearchBinary(reader.RepoDir)
	if err != nil {
		return "", err
	}
	command := exec.CommandContext(ctx, binary, "run", "--config", os.DevNull, "--stdin", "--lang", language, "--pattern", pattern, "--json=compact", "--color", "never", "--threads", "1")
	// With explicit stdin, language and empty configuration no repository discovery is needed.
	command.Dir = filepath.Dir(binary)
	command.Stdin = strings.NewReader(source)
	stdout := astCapture{limit: astOutputBytes}
	stderr := astCapture{limit: astStderrBytes}
	command.Stdout = &stdout
	command.Stderr = &stderr
	command.WaitDelay = time.Second
	err = command.Run()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if stdout.overflow {
		return "", astError("output", "ast-grep output exceeds the 2 MiB capture limit", nil)
	}
	if err != nil || len(stderr.data) > 0 {
		kind, message := "execution", "ast-grep failed; no partial matches were returned"
		if bytes.Contains(stderr.data, []byte("--lang")) {
			kind, message = "language", "ast-grep rejected the requested language"
		} else if bytes.Contains(bytes.ToLower(stderr.data), []byte("pattern")) {
			kind, message = "pattern", "ast-grep rejected or warned about the requested pattern"
		}
		return "", astError(kind, message, err)
	}
	data := bytes.TrimSpace(stdout.data)
	if len(data) == 0 || data[0] != '[' {
		return "", astError("output", "ast-grep did not return a JSON match array", nil)
	}
	var matches []astMatch
	if err := json.Unmarshal(data, &matches); err != nil {
		return "", astError("output", "ast-grep returned malformed match JSON", err)
	}
	if len(matches) == 0 {
		return "No matches found", nil
	}
	return renderASTMatches(ctx, filePath, source, matches)
}

type astCapture struct {
	data     []byte
	limit    int
	overflow bool
}

func (capture *astCapture) Write(data []byte) (int, error) {
	count := len(data)
	remaining := capture.limit - len(capture.data)
	if count > remaining {
		capture.overflow = true
	}
	capture.data = append(capture.data, data[:min(count, remaining)]...)
	return count, nil
}

type astPoint struct {
	Line   *int `json:"line"`
	Column *int `json:"column"`
}
type astMatch struct {
	Text  string `json:"text"`
	Range struct {
		Start astPoint `json:"start"`
		End   astPoint `json:"end"`
	} `json:"range"`
}

func astOffset(lines []string, offsets []int, point astPoint) (int, bool) {
	if point.Line == nil || point.Column == nil || *point.Line < 0 || *point.Line >= len(lines) || *point.Column < 0 || *point.Column > len(lines[*point.Line]) {
		return 0, false
	}
	line, column := *point.Line, 0
	// ast-grep JSON columns count Unicode scalar values, unlike Git's byte columns.
	for offset := range lines[line] {
		if column == *point.Column {
			return offsets[line] + offset, true
		}
		column++
	}
	return offsets[line] + len(lines[line]), column == *point.Column
}

func renderASTMatches(ctx context.Context, filePath, source string, matches []astMatch) (string, error) {
	lines := strings.Split(source, "\n")
	offsets := make([]int, len(lines))
	for index := 1; index < len(lines); index++ {
		offsets[index] = offsets[index-1] + len(lines[index-1]) + 1
	}
	var body strings.Builder
	truncated := len(matches) > gitGrepMaxCount
	shown := 0
	for index, match := range matches {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if index >= gitGrepMaxCount {
			break
		}
		start, validStart := astOffset(lines, offsets, match.Range.Start)
		end, validEnd := astOffset(lines, offsets, match.Range.End)
		if !validStart || !validEnd || end <= start || source[start:end] != match.Text {
			return "", astError("output", "ast-grep returned a match outside the selected file content", nil)
		}
		first, last := *match.Range.Start.Line+1, *match.Range.End.Line+1
		if *match.Range.End.Column == 0 && last > first {
			last--
		}
		text := strings.TrimSuffix(match.Text, "\n")
		if len(text) > maxSearchRowBytes {
			cut := maxSearchRowBytes
			for cut > 0 && !utf8.RuneStart(text[cut]) {
				cut--
			}
			text = text[:cut]
			truncated = true
		}
		var entry strings.Builder
		fmt.Fprintf(&entry, "MATCH_RANGE: %d-%d\n", first, last)
		for offset, line := range strings.Split(text, "\n") {
			fmt.Fprintf(&entry, "%d|%s\n", first+offset, line)
		}
		// Reserve space for provenance headers, counts and the finite truncation note.
		if body.Len()+entry.Len()+len(filePath)+512 > astResultBytes {
			truncated = true
			break
		}
		body.WriteString(entry.String())
		shown++
	}
	var result strings.Builder
	fmt.Fprintf(&result, "File: %s\nIS_TRUNCATED: %t\nMatch ranges: %d\n", filePath, truncated, shown)
	result.WriteString(body.String())
	if truncated {
		fmt.Fprintf(&result, "Note: Results limited to %d matches, 512 bytes per match and 64 KiB total. Narrow the structural pattern; omitted content is not part of this result.\n", gitGrepMaxCount)
	}
	return result.String(), nil
}
