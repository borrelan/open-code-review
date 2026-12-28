// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package tool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/alibaba/open-code-review/internal/model"
)

func astArgs(path string) map[string]any {
	return map[string]any{"file_path": path, "language": "go", "pattern": "println($$$ARGS)"}
}

func requireNativeAST(t *testing.T) {
	t.Helper()
	if !ASTSearchAvailable(t.TempDir()) {
		if os.Getenv("OCR_REQUIRE_AST_GREP") == "1" {
			t.Fatal("native ast-grep is required for acceptance")
		}
		t.Skip("optional ast-grep unavailable; OCR_REQUIRE_AST_GREP=1 requires native acceptance")
	}
}

func fakeAST(t *testing.T, mode string) {
	t.Helper()
	directory := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := "ast-grep"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	destination := filepath.Join(directory, name)
	if runtime.GOOS != "windows" {
		if err := os.Symlink(executable, destination); err != nil {
			t.Fatal(err)
		}
	} else {
		source, err := os.Open(executable)
		if err != nil {
			t.Fatal(err)
		}
		defer source.Close()
		target, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
		if err != nil {
			t.Fatal(err)
		}
		_, copyErr := io.Copy(target, source)
		if err := errors.Join(copyErr, target.Close()); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OCR_TEST_AST_BINARY", mode)
	t.Setenv("PATH", directory)
}

func init() {
	mode := os.Getenv("OCR_TEST_AST_BINARY")
	if mode == "" {
		return
	}
	output := "[]"
	switch mode {
	case "empty":
	case "marker":
		if err := os.WriteFile(os.Getenv("AST_TEST_MARKER"), []byte("executed"), 0600); err != nil {
			os.Exit(98)
		}
	case "exit99":
		os.Exit(99)
	case "nonzero":
		fmt.Fprint(os.Stdout, output)
		os.Exit(3)
	case "invalid_json":
		output = "not JSON"
	case "null":
		output = "null"
	case "missing_range":
		output = `[{"text":"hello"}]`
	case "invalid_range":
		output = `[{"text":"hello","range":{"start":{"line":50,"column":0},"end":{"line":50,"column":5}}}]`
	case "stdout_overflow":
		output = strings.Repeat("x", 2097153)
	case "stderr_overflow":
		fmt.Fprint(os.Stderr, strings.Repeat("x", 16384))
	case "pattern_warning":
		fmt.Fprint(os.Stderr, "Warning: Pattern contains an ERROR node")
	case "file":
		data, err := os.ReadFile(os.Getenv("AST_TEST_OUTPUT"))
		if err != nil {
			os.Exit(94)
		}
		output = string(data)
	case "arguments":
		want := []string{"run", "--config", os.DevNull, "--stdin", "--lang", "go", "--pattern", "println($$$ARGS)", "--json=compact", "--color", "never", "--threads", "1"}
		data, err := io.ReadAll(os.Stdin)
		if !slices.Equal(os.Args[1:], want) || err != nil || string(data) != "hello\n" {
			os.Exit(95)
		}
		output = `[{"file":"outside.go","text":"hello\n","range":{"start":{"line":0,"column":0},"end":{"line":1,"column":0}}}]`
	case "cancel":
		if err := os.WriteFile(os.Getenv("AST_TEST_PID"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
			os.Exit(96)
		}
		time.Sleep(30 * time.Second)
	default:
		os.Exit(97)
	}
	fmt.Fprint(os.Stdout, output)
	os.Exit(0)
}

func requireASTError(t *testing.T, err error, kind string) {
	t.Helper()
	var typed *ASTSearchError
	if !errors.As(err, &typed) || typed.Kind != kind {
		t.Fatalf("got %v; want ASTSearchError kind %s", err, kind)
	}
}

func astBoundarySymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation privilege is unavailable")
		}
		t.Fatal(err)
	}
}

func TestASTSearchPinnedSides(t *testing.T) {
	requireNativeAST(t)
	dir := setupTestRepo(t)
	writeTestFile(t, dir, "before.go", "package main\nfunc f(){println(\"old\")}\n")
	writeTestFile(t, dir, "deleted.go", "package main\nfunc f(){println(\"deleted\")}\n")
	comparisonGit(t, dir, "add", ".")
	comparisonGit(t, dir, "commit", "-qm", "old AST input")
	old := FileReader{RepoDir: dir, Mode: ModeCommit, Ref: getHeadCommit(t, dir)}
	comparisonGit(t, dir, "mv", "before.go", "after.go")
	comparisonGit(t, dir, "rm", "deleted.go")
	writeTestFile(t, dir, "after.go", "package main\nfunc f(){println(\"new\")}\n")
	comparisonGit(t, dir, "commit", "-qam", "new AST input")
	current := FileReader{RepoDir: dir, Mode: ModeCommit, Ref: getHeadCommit(t, dir)}
	writeTestFile(t, dir, "after.go", "package main\nfunc f(){println(\"workspace\")}\n")
	access, err := NewComparisonCodeAccess(current, old)
	if err != nil {
		t.Fatal(err)
	}
	provider := NewASTSearch(&current)
	provider.Access = access
	for _, tc := range []struct{ path, side, want string }{
		{"after.go", "new", "new"}, {"before.go", "old", "old"}, {"deleted.go", "old", "deleted"},
	} {
		args := astArgs(tc.path)
		args["side"] = tc.side
		got, err := provider.Execute(t.Context(), args)
		if err != nil || !strings.Contains(got, "println(\""+tc.want+"\")") || strings.Contains(got, "workspace") || !strings.Contains(got, "MATCH_RANGE: 2-2\n2|") {
			t.Fatalf("%s/%s: %q, %v", tc.path, tc.side, got, err)
		}
		if tc.side == "old" && !strings.HasPrefix(got, "SIDE: old\nREVISION: "+old.Ref+"\n") {
			t.Fatal("old provenance lost")
		}
	}
	for _, tc := range []struct{ path, side string }{{"before.go", "new"}, {"after.go", "old"}, {"deleted.go", "new"}} {
		args := astArgs(tc.path)
		args["side"] = tc.side
		_, err := provider.Execute(t.Context(), args)
		requireASTError(t, err, "input")
	}
	got, err := provider.Execute(t.Context(), astArgs("after.go"))
	if err != nil || !strings.Contains(got, `println("new")`) {
		t.Fatalf("default new: %q, %v", got, err)
	}
	args := astArgs("after.go")
	args["side"] = "HEAD"
	if _, err := provider.Execute(t.Context(), args); err == nil {
		t.Fatal("accepted arbitrary side")
	}
	access.oldReader = FileReader{Mode: ModeEmpty}
	args["side"] = "old"
	if got, err := provider.Execute(t.Context(), args); err == nil || got != "" || !strings.Contains(err.Error(), "SOURCE: empty-tree") {
		t.Fatalf("empty side: %q %v", got, err)
	}
}

func TestASTSearchNativeMultilineUnicodeAndNoMatch(t *testing.T) {
	requireNativeAST(t)
	dir := t.TempDir()
	writeTestFile(t, dir, "sample.go", "package main\nfunc f(){\n println(\n \"\\u754c\",\n )\n}\n")
	provider := NewASTSearch(&FileReader{RepoDir: dir})
	args := astArgs("sample.go")
	got, err := provider.Execute(t.Context(), args)
	if err != nil || !strings.Contains(got, "IS_TRUNCATED: false\n") || !strings.Contains(got, "MATCH_RANGE: 3-5\n3|println(\n4| ") || !strings.Contains(got, "5| )") {
		t.Fatalf("multiline: %q %v", got, err)
	}
	writeTestFile(t, dir, "sample.go", "package main\nfunc f(){ _ = \"\U0001f600\"; println(\"\u754c\")}\n")
	got, err = provider.Execute(t.Context(), args)
	if err != nil || !utf8.ValidString(got) || !strings.Contains(got, "println(\"\u754c\")") {
		t.Fatalf("Unicode: %q %v", got, err)
	}
	args["pattern"] = "panic($ARG)"
	if got, err := provider.Execute(t.Context(), args); err != nil || got != "No matches found" {
		t.Fatalf("no match: %q %v", got, err)
	}
	args["language"] = "not-a-language"
	_, err = provider.Execute(t.Context(), args)
	requireASTError(t, err, "language")
	args["language"], args["pattern"] = "go", "func ("
	_, err = provider.Execute(t.Context(), args)
	requireASTError(t, err, "pattern")
}

func TestASTSearchValidationAndUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if ASTSearchAvailable(t.TempDir()) {
		t.Fatal("binary discovered outside isolated PATH")
	}
	provider := NewASTSearch(nil)
	for _, tc := range []struct {
		field string
		value any
		kind  string
	}{
		{"file_path", "../x.go", "input"}, {"file_path", ".git/config", "input"}, {"file_path", ".env", "input"},
		{"file_path", "nested/.ssh/config", "input"}, {"file_path", "id_rsa", "input"}, {"file_path", "a/../x.go", "input"},
		{"file_path", "a\\b.go", "input"}, {"file_path", "a\nb.go", "input"}, {"file_path", ".netrc", "input"},
		{"file_path", "", "input"}, {"language", true, "language"}, {"language", "", "language"},
		{"language", "go\n", "language"}, {"language", strings.Repeat("g", 65), "language"},
		{"pattern", " ", "pattern"}, {"pattern", strings.Repeat("x", 4097), "pattern"}, {"pattern", 1, "pattern"},
	} {
		args := astArgs("sample.go")
		args[tc.field] = tc.value
		_, err := provider.Execute(t.Context(), args)
		requireASTError(t, err, tc.kind)
	}
	_, err := provider.Execute(t.Context(), astArgs("sample.go"))
	requireASTError(t, err, "input")
	dir := t.TempDir()
	writeTestFile(t, dir, "sample.go", "hello\n")
	provider.FileReader = &FileReader{RepoDir: dir}
	_, err = provider.Execute(t.Context(), astArgs("sample.go"))
	requireASTError(t, err, "unavailable")
	args := astArgs("sample.go")
	args["side"] = "old"
	if _, err := provider.Execute(t.Context(), args); err == nil || !strings.Contains(err.Error(), "side is not supported") {
		t.Fatalf("unsupported side: %v", err)
	}
}

func TestASTSearchExecutableRepositoryBoundary(t *testing.T) {
	for _, scenario := range []string{"selected_in_repo", "external_link_to_repo", "local_link_to_external", "repository_alias", "binary_parent_alias"} {
		t.Run(scenario, func(t *testing.T) {
			fakeAST(t, "marker")
			external, err := exec.LookPath("ast-grep")
			if err != nil {
				t.Fatal(err)
			}
			repo := t.TempDir()
			writeTestFile(t, repo, "sample.go", "hello\n")
			marker := filepath.Join(t.TempDir(), "marker")
			t.Setenv("AST_TEST_MARKER", marker)
			name := filepath.Base(external)
			local := filepath.Join(repo, name)
			if scenario == "local_link_to_external" {
				astBoundarySymlink(t, external, local)
			} else {
				data, err := os.ReadFile(external)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(local, data, 0700); err != nil {
					t.Fatal(err)
				}
			}
			scope, binaryDir := repo, repo
			switch scenario {
			case "external_link_to_repo":
				binaryDir = t.TempDir()
				astBoundarySymlink(t, local, filepath.Join(binaryDir, name))
			case "repository_alias":
				scope = filepath.Join(t.TempDir(), "repo-alias")
				astBoundarySymlink(t, repo, scope)
			case "binary_parent_alias":
				binaryDir = filepath.Join(t.TempDir(), "binary-parent")
				astBoundarySymlink(t, repo, binaryDir)
			}
			t.Setenv("PATH", binaryDir)
			if ASTSearchAvailable(scope) {
				t.Fatal("repository executable was admitted")
			}
			got, err := NewASTSearch(&FileReader{RepoDir: scope}).Execute(t.Context(), astArgs("sample.go"))
			requireASTError(t, err, "unavailable")
			if got != "" {
				t.Fatalf("refusal returned content: %q", got)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("repository executable invoked: %v", err)
			}
		})
	}
}

func TestASTSearchExecutableRequiresExistingScope(t *testing.T) {
	fakeAST(t, "empty")
	for _, scope := range []string{"", filepath.Join(t.TempDir(), "missing")} {
		if ASTSearchAvailable(scope) {
			t.Fatalf("invalid scope accepted: %q", scope)
		}
		_, err := astSearchBinary(scope)
		requireASTError(t, err, "unavailable")
	}
}

func TestASTSearchCanonicalExternalExecutable(t *testing.T) {
	fakeAST(t, "empty")
	repo := t.TempDir()
	selected, err := exec.LookPath("ast-grep")
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(selected)
	if err != nil {
		t.Fatal(err)
	}
	got, err := astSearchBinary(repo)
	if err != nil || got != want || !ASTSearchAvailable(repo) {
		t.Fatalf("external executable: %q %v want %q", got, err, want)
	}
	writeTestFile(t, repo, "sample.go", "hello\n")
	if result, err := NewASTSearch(&FileReader{RepoDir: repo}).Execute(t.Context(), astArgs("sample.go")); err != nil || result != "No matches found" {
		t.Fatalf("external positive: %q %v", result, err)
	}
}

func TestASTSearchInputGuards(t *testing.T) {
	fakeAST(t, "exit99")
	dir := t.TempDir()
	provider := NewASTSearch(&FileReader{RepoDir: dir})
	for _, contents := range []string{strings.Repeat("a", 2*1024*1024+1), "invalid\xff"} {
		writeTestFile(t, dir, "sample.go", contents)
		_, err := provider.Execute(t.Context(), astArgs("sample.go"))
		requireASTError(t, err, "input")
	}
	provider.FileReader.Omitted = model.SnapshotOmissions{"sample.go": true}
	_, err := provider.Execute(t.Context(), astArgs("sample.go"))
	requireASTError(t, err, "input")
	if !strings.Contains(err.Error(), "not captured") {
		t.Fatalf("omission lost: %v", err)
	}
	provider.FileReader.Omitted = nil
	outside := filepath.Join(t.TempDir(), "outside.go")
	if err := os.WriteFile(outside, []byte("package main"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.go")); err != nil {
		if runtime.GOOS == "windows" {
			t.Log("symlink privilege unavailable; other input guards were exercised")
			return
		}
		t.Fatal(err)
	}
	_, err = provider.Execute(t.Context(), astArgs("link.go"))
	requireASTError(t, err, "input")
}

func TestASTSearchCanonicalSecretPolicyAndInputLimit(t *testing.T) {
	fakeAST(t, "empty")
	dir := t.TempDir()
	provider := NewASTSearch(&FileReader{RepoDir: dir})
	for _, name := range []string{".env.example", ".env.sample", ".env.template", "credentials", "secret.pem", "key.key", ".aws/config"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0700); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, dir, name, "hello\n")
		got, err := provider.Execute(t.Context(), astArgs(name))
		if err != nil || got != "No matches found" {
			t.Fatalf("canonical allowed path %s: %q %v", name, got, err)
		}
	}
	writeTestFile(t, dir, "limit.go", strings.Repeat("a", 2*1024*1024))
	if got, err := provider.Execute(t.Context(), astArgs("limit.go")); err != nil || got != "No matches found" {
		t.Fatalf("exact 2 MiB input rejected: %q %v", got, err)
	}
}

func TestASTSearchRenderedTotalBudget(t *testing.T) {
	source := strings.Repeat(" \n", 250)
	match := map[string]any{"text": source, "range": map[string]any{"start": map[string]int{"line": 0, "column": 0}, "end": map[string]int{"line": 250, "column": 0}}}
	matches := make([]any, 100)
	for index := range matches {
		matches[index] = match
	}
	encoded, err := json.Marshal(matches)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "output.json")
	if err := os.WriteFile(output, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AST_TEST_OUTPUT", output)
	fakeAST(t, "file")
	dir := t.TempDir()
	writeTestFile(t, dir, "sample.go", source)
	got, err := NewASTSearch(&FileReader{RepoDir: dir}).Execute(t.Context(), astArgs("sample.go"))
	count := strings.Count(got, "MATCH_RANGE: ")
	if err != nil || len(got) > 65536 || count >= 100 || count < 2 || !strings.Contains(got, "IS_TRUNCATED: true") || !strings.Contains(got, "MATCH_RANGE: 1-250\n") || !strings.Contains(got, "64 KiB total") {
		t.Fatalf("rendered budget: matches=%d bytes=%d err=%v", count, len(got), err)
	}
}

func TestASTSearchProcessFailures(t *testing.T) {
	for _, tc := range []struct{ name, kind string }{
		{"nonzero", "execution"}, {"invalid_json", "output"}, {"null", "output"}, {"missing_range", "output"}, {"invalid_range", "output"}, {"stdout_overflow", "output"}, {"stderr_overflow", "execution"}, {"pattern_warning", "pattern"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeAST(t, tc.name)
			dir := t.TempDir()
			writeTestFile(t, dir, "sample.go", "hello\n")
			got, err := NewASTSearch(&FileReader{RepoDir: dir}).Execute(t.Context(), astArgs("sample.go"))
			requireASTError(t, err, tc.kind)
			if got != "" || strings.Contains(err.Error(), "No matches found") || len(err.Error()) > 1000 {
				t.Fatalf("unsafe failure result: %q %v", got, err)
			}
		})
	}
}

func TestASTSearchArgumentsAndIdentity(t *testing.T) {
	fakeAST(t, "arguments")
	dir := t.TempDir()
	writeTestFile(t, dir, "sample.go", "hello\n")
	got, err := NewASTSearch(&FileReader{RepoDir: dir}).Execute(t.Context(), astArgs("sample.go"))
	if err != nil || !strings.Contains(got, "File: sample.go\n") || strings.Contains(got, "outside.go") || !strings.Contains(got, "MATCH_RANGE: 1-1\n1|hello\n") {
		t.Fatalf("identity/range: %q %v", got, err)
	}
}

func TestASTSearchNativeBudgets(t *testing.T) {
	requireNativeAST(t)
	dir := t.TempDir()
	provider := NewASTSearch(&FileReader{RepoDir: dir})
	writeTestFile(t, dir, "sample.go", "package main\nfunc f(){\n"+strings.Repeat("println(1)\n", 101)+"}\n")
	got, err := provider.Execute(t.Context(), astArgs("sample.go"))
	if err != nil || strings.Count(got, "MATCH_RANGE: ") != 100 || !strings.Contains(got, "IS_TRUNCATED: true") || !strings.Contains(got, "100 matches") {
		t.Fatalf("match limit: %q %v", got, err)
	}
	writeTestFile(t, dir, "sample.go", "package main\nfunc f(){println(\""+strings.Repeat("\u754c", 400)+"\")}\n")
	got, err = provider.Execute(t.Context(), astArgs("sample.go"))
	if err != nil || !utf8.ValidString(got) || !strings.Contains(got, "IS_TRUNCATED: true") || len(got) > 65536 || !strings.Contains(got, "512 bytes") {
		t.Fatalf("excerpt: %q %v", got, err)
	}
	for line := range strings.SplitSeq(got, "\n") {
		if _, text, ok := strings.Cut(line, "|"); ok && len(text) > 512 {
			t.Fatalf("oversized row: %d", len(text))
		}
	}
}

func TestASTSearchCancellationReapsChild(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Setenv("AST_TEST_PID", pidFile)
	fakeAST(t, "cancel")
	dir := t.TempDir()
	writeTestFile(t, dir, "sample.go", "hello\n")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := NewASTSearch(&FileReader{RepoDir: dir}).Execute(ctx, astArgs("sample.go"))
		done <- err
	}()
	deadline := time.After(3 * time.Second)
	var pid int
	for pid == 0 {
		if data, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(string(data))
		}
		if pid != 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("child did not start")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled child not reaped")
	}
	if runtime.GOOS != "windows" {
		process, err := os.FindProcess(pid)
		if err != nil {
			t.Fatal(err)
		}
		if err := process.Signal(syscall.Signal(0)); err == nil {
			t.Fatalf("child %d remains", pid)
		}
		_ = process.Release()
	}
}
