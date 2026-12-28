// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package behaviortask

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/tool"
)

func TestAuthorizedSourcePathContract(test *testing.T) {
	for _, scenario := range []struct {
		path     string
		excludes []string
		allowed  bool
	}{
		{"main.go", nil, true}, {"nested/source.ts", nil, true}, {"excluded.go", []string{"excluded.go"}, false},
		{".docker/config.json", nil, false}, {".git-credentials", nil, false}, {".aws/credentials", nil, false},
		{".env", nil, false}, {"../outside.go", nil, false}, {".git/config", nil, false}, {"node_modules/lib.js", nil, false},
	} {
		if got := IsAuthorizedSourcePath(scenario.path, scenario.excludes); got != scenario.allowed {
			test.Errorf("%s: authorized=%t want=%t", scenario.path, got, scenario.allowed)
		}
	}
}

func astInput(test *testing.T) Input {
	test.Helper()
	input := fixture(test)
	writeSearchBoundaryFile(test, input.RepoDir, "before.go", "package main\nfunc f(){println(\"old\")}\n")
	writeSearchBoundaryFile(test, input.RepoDir, "removed.go", "package main\nfunc f(){println(\"removed\")}\n")
	git(test, input.RepoDir, "add", ".")
	git(test, input.RepoDir, "commit", "-qm", "AST old")
	input.Resolution.ResolvedBase = git(test, input.RepoDir, "rev-parse", "HEAD")
	git(test, input.RepoDir, "mv", "before.go", "after.go")
	git(test, input.RepoDir, "rm", "removed.go")
	writeSearchBoundaryFile(test, input.RepoDir, "after.go", "package main\nfunc f(){\n println(\n \"new\",\n )\n}\n")
	git(test, input.RepoDir, "add", ".")
	git(test, input.RepoDir, "commit", "-qm", "AST new")
	input.Resolution.ResolvedHead = git(test, input.RepoDir, "rev-parse", "HEAD")
	input.Diffs = nil
	writeSearchBoundaryFile(test, input.RepoDir, "after.go", "package main\nfunc f(){println(\"workspace\")}\n")
	return input
}

func TestASTSearchAuthorizedPinnedObservations(test *testing.T) {
	input := astInput(test)
	if !tool.ASTSearchAvailable(input.RepoDir) {
		if os.Getenv("OCR_REQUIRE_AST_GREP") == "1" {
			test.Fatal("native ast-grep required for acceptance")
		}
		test.Skip("optional ast-grep unavailable; OCR_REQUIRE_AST_GREP=1 requires native acceptance")
	}
	runner := newTestRunner(test, input, nil, nil)
	if _, exists := runner.schemas["ast_search"]; !exists {
		test.Fatal("AST schema unavailable")
	}
	for _, tc := range []struct {
		path, side, want string
		start, end       int
	}{
		{"after.go", "new", "new", 3, 5}, {"before.go", "old", "old", 2, 2}, {"removed.go", "old", "removed", 2, 2},
	} {
		outcome, err := runner.dispatch(test.Context(), "ast_search", marshal(test, map[string]any{"file_path": tc.path, "language": "go", "pattern": "println($$$ARGS)", "side": tc.side}))
		if err != nil {
			test.Fatal(err)
		}
		var got Observation
		if err := json.Unmarshal([]byte(outcome.Content), &got); err != nil {
			test.Fatal(err)
		}
		if got.ErrorClass != "" || got.Truncated || !strings.Contains(got.ReturnedContent, tc.want) || strings.Contains(got.ReturnedContent, "workspace") || len(got.Locations) != 1 {
			test.Fatalf("AST observation: %+v", got)
		}
		location := got.Locations[0]
		wantRevision := input.Resolution.ResolvedHead
		if tc.side == "old" {
			wantRevision = input.Resolution.ResolvedBase
		}
		if location.Path != tc.path || location.Side != tc.side || location.Revision != wantRevision || location.StartLine != tc.start || location.EndLine != tc.end || got.Revision != wantRevision {
			test.Fatalf("incorrect AST provenance/range: %+v", got)
		}
	}
	for _, tc := range []struct{ path, side string }{{".env", "new"}, {"excluded.go", "old"}, {"../main.go", "new"}, {"before.go", "new"}, {"after.go", "old"}, {"removed.go", "new"}} {
		got, err := runner.code.execute(test.Context(), "ast_search", map[string]any{"file_path": tc.path, "language": "go", "pattern": "println($$$ARGS)", "side": tc.side})
		if err == nil || got.ErrorClass != "unavailable" || len(got.Locations) != 0 || got.ReturnedContent != "" {
			test.Fatalf("unauthorized %s/%s: %+v %v", tc.path, tc.side, got, err)
		}
	}
	runner.code.omitted = model.SnapshotOmissions{"oversized.go": true}
	got, err := runner.code.execute(test.Context(), "ast_search", map[string]any{"file_path": "oversized.go", "language": "go", "pattern": "println($$$ARGS)"})
	if err == nil || !strings.Contains(err.Error(), "not captured") || got.ErrorClass != "unavailable" {
		test.Fatalf("omission lost: %+v %v", got, err)
	}
	for _, raw := range []string{`{"file_path":"after.go","language":"go"}`, `{"file_path":"after.go","language":"go","pattern":"f()","ref":"HEAD"}`, `{"file_path":"after.go","language":"go","pattern":"f()","side":"HEAD"}`} {
		if _, err := runner.dispatch(test.Context(), "ast_search", raw); err == nil {
			test.Fatalf("invalid AST args accepted: %s", raw)
		}
	}
}

func TestASTSearchObservationTruncationAndErrors(test *testing.T) {
	input := astInput(test)
	if !tool.ASTSearchAvailable(input.RepoDir) {
		if os.Getenv("OCR_REQUIRE_AST_GREP") == "1" {
			test.Fatal("native ast-grep required for acceptance")
		}
		test.Skip("optional ast-grep unavailable; OCR_REQUIRE_AST_GREP=1 requires native acceptance")
	}
	writeSearchBoundaryFile(test, input.RepoDir, "after.go", "package main\nfunc f(){\n"+strings.Repeat("println(1)\n", 101)+"}\n")
	git(test, input.RepoDir, "commit", "-qam", "many AST matches")
	input.Resolution.ResolvedHead = git(test, input.RepoDir, "rev-parse", "HEAD")
	code, err := prepareCodeTools(test.Context(), input, nil)
	if err != nil {
		test.Fatal(err)
	}
	args := map[string]any{"file_path": "after.go", "language": "go", "pattern": "println($$$ARGS)"}
	got, err := code.execute(test.Context(), "ast_search", args)
	if err != nil || !got.Truncated || got.Continuation == "" || len(got.Locations) != 100 {
		test.Fatalf("AST truncation: %+v %v", got, err)
	}
	args["language"] = "not-a-language"
	got, err = code.execute(test.Context(), "ast_search", args)
	if err == nil || got.ErrorClass != "tool_error" || len(got.Locations) != 0 {
		test.Fatalf("AST failure classification: %+v %v", got, err)
	}
}

func TestASTSearchUnavailableOmittedFromBehavior(test *testing.T) {
	input := fixture(test)
	if tool.ASTSearchAvailable(input.RepoDir) {
		gitPath, err := exec.LookPath("git")
		if err != nil {
			test.Fatal(err)
		}
		directory := test.TempDir()
		if err := os.Symlink(gitPath, filepath.Join(directory, "git")); err != nil {
			test.Fatal(err)
		}
		test.Setenv("PATH", directory)
	}
	runner := newTestRunner(test, input, nil, nil)
	if _, exists := runner.schemas["ast_search"]; exists {
		test.Fatal("unavailable AST advertised in behavior schema")
	}
	if _, exists := runner.code.registry.Get("ast_search"); exists {
		test.Fatal("unavailable AST registered")
	}
	if _, err := runner.dispatch(test.Context(), "ast_search", `{"file_path":"main.go","language":"go","pattern":"f()"}`); err == nil {
		test.Fatal("unavailable AST dispatched")
	}
}
