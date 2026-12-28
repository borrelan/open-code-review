// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/config/template"
	"github.com/alibaba/open-code-review/internal/config/toolsconfig"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/reviewtask"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/stdout"
	"github.com/alibaba/open-code-review/internal/tool"
)

func TestComparisonPlanningReferences(test *testing.T) {
	entries, err := toolsconfig.LoadDefault()
	if err != nil {
		test.Fatal(err)
	}
	base, err := toolsconfig.Resolve(entries, []string{"code_search", "file_read", "file_read_diff", "file_find"})
	if err != nil {
		test.Fatal(err)
	}
	before := formatToolDefs(base)
	derived, err := toolsconfig.WithComparisonSides(base)
	if err != nil {
		test.Fatal(err)
	}
	text := formatToolDefs(derived)
	if strings.Count(text, "  - side:") != 3 || strings.Contains(text, "side: The side of the current comparison to access. Defaults to new. Paths and line numbers belong to the selected side. (required)") {
		test.Fatalf("incorrect planning parameters: %s", text)
	}
	if strings.Contains(before, "  - side:") || formatToolDefs(base) != before {
		test.Fatal("comparison planning contaminated current-only references")
	}
}

type fakeAgentClient struct {
	responses []*llm.ChatResponse
	calls     int
}

func (f *fakeAgentClient) CompletionsWithCtx(_ context.Context, _ llm.ChatRequest) (*llm.ChatResponse, error) {
	if f.calls >= len(f.responses) {
		content := ""
		return &llm.ChatResponse{
			Choices: []llm.Choice{{Message: llm.ResponseMessage{Content: &content}}},
			Model:   "fake",
		}, nil
	}
	resp := f.responses[f.calls]
	f.calls++
	return resp, nil
}

func agentTaskDoneResponse() *llm.ChatResponse {
	content := ""
	return &llm.ChatResponse{
		Choices: []llm.Choice{{
			Message: llm.ResponseMessage{
				Content: &content,
				ToolCalls: []llm.ToolCall{{
					ID:   "call_done",
					Type: "function",
					Function: llm.FunctionCall{
						Name:      "task_done",
						Arguments: `{}`,
					},
				}},
			},
		}},
		Model: "fake",
		Usage: &llm.UsageInfo{PromptTokens: 10, CompletionTokens: 5},
	}
}

func codeCommentResponse(path string) *llm.ChatResponse {
	content := ""
	args := map[string]any{
		"comments": []any{
			map[string]any{
				"content":       "potential null pointer",
				"existing_code": "foo := bar.Baz()",
				"path":          path,
			},
		},
	}
	argsJSON, _ := json.Marshal(args)
	return &llm.ChatResponse{
		Choices: []llm.Choice{{
			Message: llm.ResponseMessage{
				Content: &content,
				ToolCalls: []llm.ToolCall{{
					ID:   "call_comment",
					Type: "function",
					Function: llm.FunctionCall{
						Name:      "code_comment",
						Arguments: string(argsJSON),
					},
				}},
			},
		}},
		Model: "fake",
		Usage: &llm.UsageInfo{PromptTokens: 50, CompletionTokens: 20},
	}
}

// TestBuildGroupFilterCommentsJSON covers the group-level serialization: the
// filter sees one flat, globally indexed list spanning every file in the group,
// so each entry must carry its own path — that is what lets the model tell which
// diff a candidate comment belongs to, and what parseFilterDecision's c-N indices
// are resolved against.
func TestBuildGroupFilterCommentsJSON(t *testing.T) {
	tests := []struct {
		name     string
		comments []model.LlmComment
		wantIDs  []string
	}{
		{
			name:     "empty slice",
			comments: nil,
			wantIDs:  nil,
		},
		{
			name: "single comment",
			comments: []model.LlmComment{
				{Path: "a.go", Content: "fix this", ExistingCode: "old code"},
			},
			wantIDs: []string{"c-0"},
		},
		{
			name: "ids stay sequential across files",
			comments: []model.LlmComment{
				{Path: "a.go", Content: "issue A"},
				{Path: "b.xml", Content: "issue B", ExistingCode: "existing"},
				{Path: "a.go", Content: "issue C"},
			},
			wantIDs: []string{"c-0", "c-1", "c-2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildGroupFilterCommentsJSON(tt.comments)

			var items []struct {
				ID           string `json:"id"`
				Path         string `json:"path"`
				Content      string `json:"content"`
				ExistingCode string `json:"existing_code,omitempty"`
			}
			if err := json.Unmarshal([]byte(got), &items); err != nil {
				t.Fatalf("invalid JSON: %v\nraw: %s", err, got)
			}

			if len(items) != len(tt.comments) {
				t.Fatalf("len = %d, want %d", len(items), len(tt.comments))
			}

			for i, item := range items {
				if tt.wantIDs != nil && item.ID != tt.wantIDs[i] {
					t.Errorf("items[%d].ID = %q, want %q", i, item.ID, tt.wantIDs[i])
				}
				if item.Path != tt.comments[i].Path {
					t.Errorf("items[%d].Path = %q, want %q", i, item.Path, tt.comments[i].Path)
				}
				if item.Content != tt.comments[i].Content {
					t.Errorf("items[%d].Content = %q, want %q", i, item.Content, tt.comments[i].Content)
				}
				if item.ExistingCode != tt.comments[i].ExistingCode {
					t.Errorf("items[%d].ExistingCode = %q, want %q", i, item.ExistingCode, tt.comments[i].ExistingCode)
				}
			}
		})
	}
}

func TestParseFilterResponse(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		total   int
		wantSet map[int]struct{}
	}{
		{
			name:    "valid JSON array",
			raw:     `["c-0","c-2","c-4"]`,
			total:   5,
			wantSet: map[int]struct{}{0: {}, 2: {}, 4: {}},
		},
		{
			name:    "markdown fenced JSON",
			raw:     "```json\n[\"c-1\"]\n```",
			total:   3,
			wantSet: map[int]struct{}{1: {}},
		},
		{
			name:    "out-of-range indices ignored",
			raw:     `["c-0","c-10","c-99"]`,
			total:   5,
			wantSet: map[int]struct{}{0: {}},
		},
		{
			name:    "negative index ignored",
			raw:     `["c--1","c-0"]`,
			total:   2,
			wantSet: map[int]struct{}{0: {}},
		},
		{
			name:    "invalid ID format ignored",
			raw:     `["x-0","c-abc","c-1"]`,
			total:   3,
			wantSet: map[int]struct{}{1: {}},
		},
		{
			name:    "invalid JSON returns nil",
			raw:     `not json`,
			total:   5,
			wantSet: nil,
		},
		{
			name:    "empty array",
			raw:     `[]`,
			total:   5,
			wantSet: map[int]struct{}{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := parseFilterDecision(nil, tt.raw, tt.total, false)
			if tt.wantSet == nil {
				if got != nil {
					t.Errorf("expected nil, got %v", got)
				}
				return
			}
			if len(got) != len(tt.wantSet) {
				t.Fatalf("len = %d, want %d; got %v", len(got), len(tt.wantSet), got)
			}
			for idx := range tt.wantSet {
				if _, ok := got[idx]; !ok {
					t.Errorf("missing index %d in result", idx)
				}
			}
		})
	}
}

func TestParseFilterToolCalls(t *testing.T) {
	tests := []struct {
		name    string
		calls   []llm.ToolCall
		total   int
		wantSet map[int]struct{}
	}{
		{
			name:    "no tool calls",
			calls:   nil,
			total:   5,
			wantSet: nil,
		},
		{
			name: "report_incorrect_comments with IDs",
			calls: []llm.ToolCall{{
				Function: llm.FunctionCall{
					Name:      "report_incorrect_comments",
					Arguments: `{"comment_ids": ["c-0", "c-2"]}`,
				},
			}},
			total:   5,
			wantSet: map[int]struct{}{0: {}, 2: {}},
		},
		{
			name: "approve_all_comments returns empty map",
			calls: []llm.ToolCall{{
				Function: llm.FunctionCall{
					Name:      "approve_all_comments",
					Arguments: `{}`,
				},
			}},
			total:   5,
			wantSet: map[int]struct{}{},
		},
		{
			name: "ignores non-matching tool names",
			calls: []llm.ToolCall{{
				Function: llm.FunctionCall{
					Name:      "other_tool",
					Arguments: `{"comment_ids": ["c-0"]}`,
				},
			}},
			total:   5,
			wantSet: nil,
		},
		{
			name: "out-of-range indices ignored",
			calls: []llm.ToolCall{{
				Function: llm.FunctionCall{
					Name:      "report_incorrect_comments",
					Arguments: `{"comment_ids": ["c-0", "c-10"]}`,
				},
			}},
			total:   5,
			wantSet: map[int]struct{}{0: {}},
		},
		{
			name: "invalid JSON arguments falls through",
			calls: []llm.ToolCall{{
				Function: llm.FunctionCall{
					Name:      "report_incorrect_comments",
					Arguments: `not json`,
				},
			}},
			total:   5,
			wantSet: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := parseFilterDecision(tt.calls, "", tt.total, false)
			if tt.wantSet == nil {
				if got != nil {
					t.Errorf("expected nil, got %v", got)
				}
				return
			}
			if len(got) != len(tt.wantSet) {
				t.Fatalf("len = %d, want %d; got %v", len(got), len(tt.wantSet), got)
			}
			for idx := range tt.wantSet {
				if _, ok := got[idx]; !ok {
					t.Errorf("missing index %d in result", idx)
				}
			}
		})
	}
}

// logExclusions switches on the exclusion reason with a `continue` default, so
// a reason with no case arm is dropped from the log and the filtered count alike.
func TestLogExclusions_SecretPath(t *testing.T) {
	agent := New(Args{})
	decisions := []fileDecision{
		{Diff: model.Diff{NewPath: ".env"}, Reason: ExcludeSecret},
	}

	var buf bytes.Buffer
	restore := stdout.Swap(&buf)
	agent.logExclusions(decisions)
	restore()

	got := buf.String()
	if !strings.Contains(got, ".env") {
		t.Errorf("log = %q, want it to name the skipped secret path", got)
	}
	if !strings.Contains(got, "secret path") {
		t.Errorf("log = %q, want secret-specific wording, not the path/extension wording", got)
	}
	// The rollup only prints when staticSkipped was incremented, so its presence
	// proves the decision reached a real case arm rather than `default`.
	if !strings.Contains(got, "Filtered 1 file(s)") {
		t.Errorf("log = %q, want the secret exclusion counted in the rollup", got)
	}
}

func TestExtFromPath(t *testing.T) {
	a := New(Args{})

	tests := []struct {
		path string
		want string
	}{
		{"main.go", ".go"},
		{"src/app.tsx", ".tsx"},
		{"path/to/FILE.JSON", ".json"},
		{"Makefile", ""},
		{".gitignore", ""},
		{"dir/.hidden", ""},
		{"archive.tar.gz", ".gz"},
		{"no-ext", ""},
		{"path/to/", ""},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := a.extFromPath(tt.path)
			if got != tt.want {
				t.Errorf("extFromPath(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

func TestFormatToolDefs(t *testing.T) {
	t.Run("empty defs returns empty string", func(t *testing.T) {
		got := formatToolDefs(nil)
		if got != "" {
			t.Errorf("expected empty, got %q", got)
		}
	})

	t.Run("single tool with parameters", func(t *testing.T) {
		defs := []llm.ToolDef{
			{
				Type: "function",
				Function: llm.FunctionDef{
					Name:        "file_read",
					Description: "Read a file from the repository",
					Parameters: map[string]any{
						"type": "object",
						"properties": map[string]any{
							"path": map[string]any{
								"type":        "string",
								"description": "File path to read",
							},
							"start_line": map[string]any{
								"type":        "integer",
								"description": "Starting line number",
							},
						},
						"required": []any{"path"},
					},
				},
			},
		}
		got := formatToolDefs(defs)
		if !strings.Contains(got, "### Available Tools") {
			t.Error("missing header")
		}
		if !strings.Contains(got, "**file_read**") {
			t.Error("missing tool name")
		}
		if !strings.Contains(got, "Read a file from the repository") {
			t.Error("missing description")
		}
		if !strings.Contains(got, "path") {
			t.Error("missing parameter name")
		}
		if !strings.Contains(got, "(required)") {
			t.Error("missing required marker")
		}
	})

	t.Run("parameters preserve raw JSON order", func(t *testing.T) {
		raw := json.RawMessage(`{
			"name":"code_search",
			"description":"Search code",
			"parameters":{
				"type":"object",
				"properties":{
					"query":{"description":"Query string"},
					"path_glob":{"description":"Path glob"},
					"case_sensitive":{"description":"Match case"},
					"max_results":{"description":"Maximum results"}
				},
				"required":["query"]
			}
		}`)
		defs := []llm.ToolDef{
			{
				Type: "function",
				Function: llm.FunctionDef{
					Name:          "code_search",
					Description:   "Search code",
					RawDefinition: raw,
					Parameters: map[string]any{
						"type": "object",
						"properties": map[string]any{
							"query": map[string]any{
								"description": "Query string",
							},
							"path_glob": map[string]any{
								"description": "Path glob",
							},
							"case_sensitive": map[string]any{
								"description": "Match case",
							},
							"max_results": map[string]any{
								"description": "Maximum results",
							},
						},
						"required": []any{"query"},
					},
				},
			},
		}

		got := formatToolDefs(defs)
		wantLines := []string{
			"  - query: Query string (required)",
			"  - path_glob: Path glob",
			"  - case_sensitive: Match case",
			"  - max_results: Maximum results",
		}
		last := -1
		for _, line := range wantLines {
			idx := strings.Index(got, line)
			if idx == -1 {
				t.Fatalf("missing parameter line %q in:\n%s", line, got)
			}
			if idx <= last {
				t.Fatalf("parameter line %q is out of order in:\n%s", line, got)
			}
			last = idx
		}
	})

	t.Run("fallback parameters are sorted when raw order is unavailable", func(t *testing.T) {
		defs := []llm.ToolDef{
			{
				Type: "function",
				Function: llm.FunctionDef{
					Name:        "code_search",
					Description: "Search code",
					Parameters: map[string]any{
						"type": "object",
						"properties": map[string]any{
							"query": map[string]any{
								"description": "Query string",
							},
							"case_sensitive": map[string]any{
								"description": "Match case",
							},
							"path_glob": map[string]any{
								"description": "Path glob",
							},
							"max_results": map[string]any{
								"description": "Maximum results",
							},
						},
						"required": []any{"query"},
					},
				},
			},
		}

		got := formatToolDefs(defs)
		wantLines := []string{
			"  - case_sensitive: Match case",
			"  - max_results: Maximum results",
			"  - path_glob: Path glob",
			"  - query: Query string (required)",
		}
		last := -1
		for _, line := range wantLines {
			idx := strings.Index(got, line)
			if idx == -1 {
				t.Fatalf("missing parameter line %q in:\n%s", line, got)
			}
			if idx <= last {
				t.Fatalf("parameter line %q is out of order in:\n%s", line, got)
			}
			last = idx
		}
	})

	t.Run("tool without parameters", func(t *testing.T) {
		defs := []llm.ToolDef{
			{
				Type: "function",
				Function: llm.FunctionDef{
					Name:        "task_done",
					Description: "Signal task completion",
					Parameters:  map[string]any{},
				},
			},
		}
		got := formatToolDefs(defs)
		if !strings.Contains(got, "**task_done**") {
			t.Error("missing tool name")
		}
		if strings.Contains(got, "Parameters:") {
			t.Error("should not show Parameters section for empty params")
		}
	})

	t.Run("multiple tools", func(t *testing.T) {
		defs := []llm.ToolDef{
			{Type: "function", Function: llm.FunctionDef{Name: "tool_a", Description: "desc a"}},
			{Type: "function", Function: llm.FunctionDef{Name: "tool_b", Description: "desc b"}},
		}
		got := formatToolDefs(defs)
		if !strings.Contains(got, "tool_a") || !strings.Contains(got, "tool_b") {
			t.Errorf("missing tools in output: %s", got)
		}
	})
}

// selectionReasons indexes a selection pass by path so the tests can assert on
// the decision the run and `--preview` now share.
func selectionReasons(decisions []fileDecision) map[string]ExcludeReason {
	reasons := make(map[string]ExcludeReason, len(decisions))
	for _, dec := range decisions {
		reasons[effectivePath(dec.Diff)] = dec.Reason
	}
	return reasons
}

func TestSelectFilesTooLarge(t *testing.T) {
	a := New(Args{
		Template: template.Template{MaxTokens: 100},
	})

	diffs := []model.Diff{
		{NewPath: "small.go", Diff: "short diff"},
		{NewPath: "large.go", Diff: strings.Repeat("word ", 500)},
	}

	reasons := selectionReasons(a.selectFiles(diffs))
	if reasons["small.go"] != ExcludeNone {
		t.Errorf("small.go reason = %q, want selected", reasons["small.go"])
	}
	if reasons["large.go"] != ExcludeTooLarge {
		t.Errorf("large.go reason = %q, want %q", reasons["large.go"], ExcludeTooLarge)
	}
}

// exactNTokens uses a four-byte fragment that is one cl100k_base token, so it
// also stays exact under CountTokens' four-bytes-per-token fallback.
func exactNTokens(t *testing.T, n int) string {
	t.Helper()
	s := strings.Repeat("test", n)
	if got := llm.CountTokens(s); got != n {
		t.Fatalf("fixture drift: llm.CountTokens(<%d-token string>) = %d, want %d", n, got, n)
	}
	return s
}

// TestSelectFilesTooLarge_Boundary pins the 80% threshold exactly: with
// MaxTokens=100 the limit is 80, so an 80-token diff is kept and an 81-token
// one is dropped. TestSelectFilesTooLarge above uses margins wide enough to
// pass at any threshold, so it does not pin the value.
func TestSelectFilesTooLarge_Boundary(t *testing.T) {
	a := New(Args{
		Template: template.Template{MaxTokens: 100},
	})

	diffs := []model.Diff{
		{NewPath: "at-limit.go", Diff: exactNTokens(t, 80)},
		{NewPath: "over-limit.go", Diff: exactNTokens(t, 81)},
	}

	reasons := selectionReasons(a.selectFiles(diffs))
	if reasons["at-limit.go"] != ExcludeNone {
		t.Errorf("at-limit.go reason = %q, want selected", reasons["at-limit.go"])
	}
	if reasons["over-limit.go"] != ExcludeTooLarge {
		t.Errorf("over-limit.go reason = %q, want %q", reasons["over-limit.go"], ExcludeTooLarge)
	}
}

func TestSelectFilesTooLarge_ZeroMaxTokens(t *testing.T) {
	a := New(Args{
		Template: template.Template{MaxTokens: 0},
	})

	diffs := []model.Diff{{NewPath: "a.go", Diff: strings.Repeat("word ", 500)}}
	if reason := a.selectFiles(diffs)[0].Reason; reason != ExcludeNone {
		t.Errorf("reason = %q, want selected when MaxTokens=0 disables the size gate", reason)
	}
}

func TestReviewItemFingerprintIgnoresTrailingLineEndings(t *testing.T) {
	base := model.Diff{
		OldPath: "main.go",
		NewPath: "main.go",
		Diff:    "@@ -1 +1 @@\n-old\n+new",
	}
	want := reviewItemFingerprint(session.ReviewModeRange, base)

	for name, suffix := range map[string]string{
		"lf":               "\n",
		"crlf":             "\r\n",
		"extra blank line": "\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			d := base
			d.Diff += suffix
			if got := reviewItemFingerprint(session.ReviewModeRange, d); got != want {
				t.Errorf("fingerprint = %q, want %q", got, want)
			}
		})
	}

	withContextLine := base
	withContextLine.Diff += "\n "
	if got := reviewItemFingerprint(session.ReviewModeRange, withContextLine); got == want {
		t.Error("fingerprint ignored a real trailing context line")
	}
}

// TestReviewItemFingerprintStableAcrossPatchPosition pins down the --resume
// guarantee end to end: the patch splitter leaves position-dependent trailing
// line endings on each file section, so the fingerprint must be derived from
// real diff.ParseDiffText output with the target file in different positions.
func TestReviewItemFingerprintStableAcrossPatchPosition(t *testing.T) {
	section := func(path, from, to string) string {
		return "diff --git a/" + path + " b/" + path + "\n" +
			"--- a/" + path + "\n+++ b/" + path + "\n" +
			"@@ -1 +1 @@\n-" + from + "\n+" + to + "\n"
	}

	// Pre-create the files so finalizeDiff's working-tree read succeeds and the
	// test does not emit spurious "cannot read file" warnings.
	dir := t.TempDir()
	for _, name := range []string{"a.go", "z.go"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("new\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	target, other := section("a.go", "old", "new"), section("z.go", "x", "y")

	fingerprintOfA := func(t *testing.T, patch string) string {
		t.Helper()
		diffs, err := diff.ParseDiffText(context.Background(), patch, dir, "", nil)
		if err != nil {
			t.Fatalf("ParseDiffText: %v", err)
		}
		for _, d := range diffs {
			if d.NewPath == "a.go" {
				return reviewItemFingerprint(session.ReviewModeRange, d)
			}
		}
		t.Fatal("a.go missing from parsed diffs")
		return ""
	}

	for _, tc := range []struct {
		name, last, first string
	}{
		// The splitter leaves a trailing newline on whichever file is last.
		{"plain patch", other + target, target + other},
		// Workspace mode joins untracked file diffs with "\n\n", so the trailing
		// run is longer than a single newline.
		{"untracked join", other + "\n\n" + target + "\n\n", target + "\n\n" + other + "\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, want := fingerprintOfA(t, tc.last), fingerprintOfA(t, tc.first); got != want {
				t.Errorf("fingerprint depends on position in patch:\n last  = %s\n first = %s", got, want)
			}
		})
	}
}

func TestApplyResumeReusesCompletedItemsAcrossModels(t *testing.T) {
	diffs := []model.Diff{
		{OldPath: "a.go", NewPath: "a.go", Diff: "+a", Insertions: 1},
		{OldPath: "b.go", NewPath: "b.go", Diff: "+b", Insertions: 1},
	}
	fp := reviewItemFingerprint(session.ReviewModeRange, diffs[0])
	resume := &session.ResumeState{
		SessionID:  "old-session",
		Model:      "anthropic-model",
		ReviewMode: session.ReviewModeRange,
		DiffFrom:   "main",
		DiffTo:     "feature",
		Items: map[string]session.ResumeItem{
			fp: {
				FilePath:    "a.go",
				OldPath:     "a.go",
				NewPath:     "a.go",
				Fingerprint: fp,
				Comments: []model.LlmComment{{
					Path:    "a.go",
					Content: "cached comment",
				}},
			},
		},
		// The checkpoint line alone earns no reuse: coverage is the parent
		// manifest's to state, so a.go is only eligible because the parent settled
		// it as completed.
		Manifest: &session.RunManifest{
			Coverage: session.Coverage{Completed: []session.CoverageItem{{ItemID: fp, Fingerprint: fp}}},
		},
	}
	collector := tool.NewCommentCollector()
	sess := session.New(t.TempDir(), "feature", "openai-model", session.SessionOptions{
		ReviewMode:  session.ReviewModeRange,
		DiffFrom:    "main",
		DiffTo:      "feature",
		ResumedFrom: "old-session",
	})
	defer sess.Finalize()
	a := New(Args{
		From:             "main",
		To:               "feature",
		Model:            "openai-model",
		CommentCollector: collector,
		Resume:           resume,
		Session:          sess,
	})

	toDispatch := a.applyResume(diffs)
	if len(toDispatch) != 1 || toDispatch[0].NewPath != "b.go" {
		t.Fatalf("toDispatch = %+v, want only b.go", toDispatch)
	}
	comments := collector.Comments()
	if len(comments) != 1 || comments[0].Content != "cached comment" {
		t.Fatalf("comments = %+v", comments)
	}
	info := a.ResumeInfo()
	if info == nil || info.ReusedFiles != 1 || info.RerunFiles != 1 || info.PreviousModel != "anthropic-model" || info.CurrentModel != "openai-model" {
		t.Fatalf("ResumeInfo = %+v", info)
	}
}

func TestApplyResumeWorkspaceReusesCompletedItems(t *testing.T) {
	diffs := []model.Diff{
		{OldPath: "a.go", NewPath: "a.go", Diff: "+a", Insertions: 1},
		{OldPath: "b.go", NewPath: "b.go", Diff: "+b", Insertions: 1},
	}
	fp := reviewItemFingerprint(session.ReviewModeWorkspace, diffs[0])
	resume := &session.ResumeState{
		SessionID:  "old-workspace-session",
		Model:      "openai-model",
		ReviewMode: session.ReviewModeWorkspace,
		Items: map[string]session.ResumeItem{
			fp: {
				FilePath:    "a.go",
				OldPath:     "a.go",
				NewPath:     "a.go",
				Fingerprint: fp,
				Comments: []model.LlmComment{{
					Path:    "a.go",
					Content: "cached workspace comment",
				}},
			},
		},
		Manifest: &session.RunManifest{
			Coverage: session.Coverage{Completed: []session.CoverageItem{{ItemID: fp, Fingerprint: fp}}},
		},
	}
	collector := tool.NewCommentCollector()
	sess := session.New(t.TempDir(), "feature", "openai-model", session.SessionOptions{
		ReviewMode:  session.ReviewModeWorkspace,
		ResumedFrom: "old-workspace-session",
	})
	defer sess.Finalize()
	a := New(Args{
		ReviewMode:       session.ReviewModeWorkspace,
		Model:            "openai-model",
		CommentCollector: collector,
		Resume:           resume,
		Session:          sess,
	})

	toDispatch := a.applyResume(diffs)
	if len(toDispatch) != 1 || toDispatch[0].NewPath != "b.go" {
		t.Fatalf("toDispatch = %+v, want only b.go", toDispatch)
	}
	if comments := collector.Comments(); len(comments) != 1 || comments[0].Content != "cached workspace comment" {
		t.Fatalf("comments = %+v", comments)
	}
}

// TestAgentGettersNil covers the defensive early returns in the accessor
// methods when the agent (or its session) was never fully constructed, so
// callers never advertise a resume target that does not exist.
func TestAgentGettersNil(t *testing.T) {
	var nilAgent *Agent
	if got := nilAgent.SessionID(); got != "" {
		t.Errorf("nil agent SessionID = %q, want empty", got)
	}
	if got := nilAgent.RunManifest(); got != nil {
		t.Errorf("nil agent RunManifest = %v, want nil", got)
	}

	// An agent with no session must also return the empty/nil sentinels.
	empty := &Agent{}
	if got := empty.SessionID(); got != "" {
		t.Errorf("sessionless SessionID = %q, want empty", got)
	}
	if got := empty.RunManifest(); got != nil {
		t.Errorf("sessionless RunManifest = %v, want nil", got)
	}
	if got := empty.ResumeInfo(); got != nil {
		t.Errorf("resumeless ResumeInfo = %v, want nil", got)
	}
}

// TestSummarizeSelection pins what Run reports and keeps: only files that pass
// every gate are counted as selected, while deletions stay in the working diff
// set (they are never dispatched but still describe the change).
func TestSummarizeSelection(t *testing.T) {
	a := New(Args{Template: template.Template{MaxTokens: 100}})
	diffs := []model.Diff{
		{NewPath: "main.go", Insertions: 10, Deletions: 2},
		{NewPath: "deleted.go", IsDeleted: true, Deletions: 20},
		{NewPath: "binary.bin", IsBinary: true},
		{NewPath: "helper.go", Insertions: 5},
		{NewPath: "huge.go", Diff: strings.Repeat("word ", 500)},
	}

	kept, counts := summarizeSelection(a.selectFiles(diffs))
	if counts.Selected != 2 {
		t.Errorf("selected = %d, want 2 (main.go, helper.go)", counts.Selected)
	}
	if counts.TooLarge != 1 {
		t.Errorf("tooLarge = %d, want 1 (huge.go)", counts.TooLarge)
	}
	var keptPaths []string
	for _, d := range kept {
		keptPaths = append(keptPaths, d.NewPath)
	}
	want := []string{"main.go", "deleted.go", "helper.go"}
	if !slices.Equal(keptPaths, want) {
		t.Errorf("kept = %v, want %v", keptPaths, want)
	}
}

func TestBuildChangeFilesExceptGroup(t *testing.T) {
	a := New(Args{})
	a.diffs = []model.Diff{
		{NewPath: "main.go", OldPath: "main.go", Insertions: 4, Deletions: 2},
		{NewPath: "moved_new.go", OldPath: "moved_old.go", IsRenamed: true},
		{NewPath: "helper.go", OldPath: "helper.go", IsNew: true, Insertions: 12},
		// A deletion as ParseDiffText produces it: NewPath is the sentinel and
		// the name is in OldPath.
		{NewPath: "/dev/null", OldPath: "removed.go", IsDeleted: true, Deletions: 30},
		{NewPath: "renamed.go", OldPath: "old_name.go", IsRenamed: true, Insertions: 5, Deletions: 5},
		{NewPath: "bin.dat", OldPath: "bin.dat", IsBinary: true},
	}

	// Every member of the group must drop out, not just one file: the group's own
	// diffs are already in <review_files>, so repeating them here would tell the
	// model they are outside its review scope.
	group := []model.Diff{
		{NewPath: "main.go", OldPath: "main.go"},
		{NewPath: "moved_new.go", OldPath: "moved_old.go", IsRenamed: true},
	}
	got := a.buildChangeFilesExceptGroup(group)

	for _, member := range []string{"main.go", "moved_new.go"} {
		if strings.Contains(got, member) {
			t.Errorf("group member %s should not appear", member)
		}
	}
	// A renamed group member is excluded by its old path too, so the file cannot
	// slip back in under the name it had before the rename.
	if strings.Contains(got, "moved_old.go") {
		t.Error("group member's old path should not appear")
	}
	// renamed.go is outside the group, so RENAMED must still be reachable.
	if !strings.Contains(got, "RENAMED") {
		t.Error("expected RENAMED status for the non-member rename")
	}
	if !strings.Contains(got, "ADDED") {
		t.Error("expected ADDED status for new file")
	}
	if !strings.Contains(got, "DELETED") {
		t.Error("expected DELETED status")
	}
	// Churn stats must follow the path so the model can size up each diff before
	// requesting it.
	for _, want := range []string{
		"ADDED   helper.go (+12/-0)",
		"DELETED   removed.go (+0/-30)",
		"RENAMED   renamed.go (+5/-5)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q", want)
		}
	}
	if strings.Contains(got, "bin.dat") {
		t.Error("binary files should be skipped")
	}
	if strings.Contains(got, "/dev/null") {
		t.Errorf("a deletion must be listed under its own path, not the /dev/null sentinel; got:\n%s", got)
	}

	// The separator is emitted before each entry, so a skipped final diff cannot
	// leave a trailing newline behind. Excluding an entire group (plus binaries)
	// makes "the last diff is skipped" the common case, so assert the exact string
	// for both orderings rather than only the substrings above.
	t.Run("no trailing newline when the last diff is skipped", func(t *testing.T) {
		a := New(Args{})
		a.diffs = []model.Diff{
			{NewPath: "kept.go", OldPath: "kept.go", Insertions: 3, Deletions: 1},
			{NewPath: "bin.dat", OldPath: "bin.dat", IsBinary: true},
			{NewPath: "member.go", OldPath: "member.go"},
		}
		group := []model.Diff{{NewPath: "member.go", OldPath: "member.go"}}
		if got, want := a.buildChangeFilesExceptGroup(group), "MODIFIED   kept.go (+3/-1)"; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("entries are newline separated with a skip between them", func(t *testing.T) {
		a := New(Args{})
		a.diffs = []model.Diff{
			{NewPath: "a.go", OldPath: "a.go", Insertions: 1},
			{NewPath: "member.go", OldPath: "member.go"},
			{NewPath: "b.go", OldPath: "b.go", IsNew: true, Insertions: 7},
		}
		group := []model.Diff{{NewPath: "member.go", OldPath: "member.go"}}
		want := "MODIFIED   a.go (+1/-0)\nADDED   b.go (+7/-0)"
		if got := a.buildChangeFilesExceptGroup(group); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("everything excluded yields an empty string", func(t *testing.T) {
		a := New(Args{})
		a.diffs = []model.Diff{
			{NewPath: "member.go", OldPath: "member.go"},
			{NewPath: "bin.dat", OldPath: "bin.dat", IsBinary: true},
		}
		group := []model.Diff{{NewPath: "member.go", OldPath: "member.go"}}
		if got := a.buildChangeFilesExceptGroup(group); got != "" {
			t.Errorf("got %q, want empty", got)
		}
	})
}

func TestDispatchSubtasks_WithFakeLLM(t *testing.T) {
	client := &fakeAgentClient{responses: []*llm.ChatResponse{
		codeCommentResponse("main.go"),
		agentTaskDoneResponse(),
	}}

	collector := tool.NewCommentCollector()
	reg := tool.NewRegistry()
	reg.Register(&tool.CodeCommentProvider{Collector: collector})

	a := New(Args{
		LLMClient:        client,
		Model:            "fake",
		CommentCollector: collector,
		Tools:            reg,
		Template: template.Template{
			MaxTokens:           100000,
			MaxToolRequestTimes: 10,
			MainTask: template.LlmConversation{
				Messages: []template.ChatMessage{
					{Role: "user", Content: "Review {{diffs}}"},
				},
			},
		},
		MainToolDefs: []llm.ToolDef{
			{Type: "function", Function: llm.FunctionDef{Name: "task_done", Description: "done"}},
			{Type: "function", Function: llm.FunctionDef{Name: "code_comment", Description: "comment"}},
		},
	})

	a.diffs = []model.Diff{
		{NewPath: "main.go", OldPath: "main.go", Diff: "+new line", Insertions: 1},
	}
	a.currentDate = "2025-06-26 10:00"

	comments, err := a.dispatchSubtasks(context.Background())
	if err != nil {
		t.Fatalf("dispatchSubtasks: %v", err)
	}
	if len(comments) != 1 {
		t.Fatalf("expected 1 comment, got %d", len(comments))
	}
	if comments[0].Path != "main.go" {
		t.Errorf("Path = %q, want main.go", comments[0].Path)
	}
	if !strings.Contains(comments[0].Content, "null pointer") {
		t.Errorf("Content = %q", comments[0].Content)
	}
}

func TestDispatchSubtasks_TokenThresholdSkipIsNotReusableCheckpoint(t *testing.T) {
	tmpHome := t.TempDir()
	setTestHome(t, tmpHome)
	repoDir := t.TempDir()
	sess := session.New(repoDir, "feature", "fake", session.SessionOptions{
		ReviewMode: session.ReviewModeRange,
		DiffFrom:   "main",
		DiffTo:     "feature",
	})

	client := &fakeAgentClient{responses: []*llm.ChatResponse{
		agentTaskDoneResponse(),
	}}
	a := New(Args{
		From:      "main",
		To:        "feature",
		LLMClient: client,
		Model:     "fake",
		Session:   sess,
		Template: template.Template{
			MaxTokens:           100,
			MaxToolRequestTimes: 5,
			MainTask: template.LlmConversation{
				Messages: []template.ChatMessage{
					{Role: "user", Content: strings.Repeat("context ", 200) + "{{diffs}}"},
				},
			},
		},
	})
	diff := model.Diff{NewPath: "large-prompt.go", OldPath: "large-prompt.go", Diff: "+x", Insertions: 1}
	a.diffs = []model.Diff{diff}
	a.currentDate = "2025-06-26 10:00"

	comments, err := a.dispatchSubtasks(context.Background())
	if err != nil {
		t.Fatalf("dispatchSubtasks: %v", err)
	}
	if len(comments) != 0 {
		t.Fatalf("expected no comments, got %d", len(comments))
	}
	if client.calls != 0 {
		t.Fatalf("threshold skip should not call LLM, got %d calls", client.calls)
	}
	sess.Finalize()

	state, err := session.LoadResumeState(repoDir, sess.SessionID)
	if err != nil {
		t.Fatalf("LoadResumeState: %v", err)
	}
	if state.CompletedCount() != 0 {
		t.Fatalf("CompletedCount = %d, want 0", state.CompletedCount())
	}
	fp := reviewItemFingerprint(session.ReviewModeRange, diff)
	if _, ok := state.Item(fp); ok {
		t.Fatal("token-threshold skip was recorded as a reusable checkpoint")
	}
	summary, items, err := session.LoadDetail(repoDir, sess.SessionID)
	if err != nil {
		t.Fatalf("LoadDetail: %v", err)
	}
	if summary.CompletedFiles != 0 || summary.FailedFiles != 1 {
		t.Fatalf("summary counts = completed %d failed %d, want completed 0 failed 1", summary.CompletedFiles, summary.FailedFiles)
	}
	if len(items) != 1 || items[0].Type != "failed" || !strings.Contains(items[0].Error, "prompt tokens") {
		t.Fatalf("items = %+v, want one token-threshold failed item", items)
	}
}

func TestDispatchSubtasks_MainTaskWithoutTaskDoneIsNotReusableCheckpoint(t *testing.T) {
	tmpHome := t.TempDir()
	setTestHome(t, tmpHome)
	repoDir := t.TempDir()
	sess := session.New(repoDir, "feature", "fake", session.SessionOptions{
		ReviewMode: session.ReviewModeRange,
		DiffFrom:   "main",
		DiffTo:     "feature",
	})

	emptyContent := ""
	client := &fakeAgentClient{responses: []*llm.ChatResponse{{
		Choices: []llm.Choice{{Message: llm.ResponseMessage{Content: &emptyContent}}},
		Model:   "fake",
		Usage:   &llm.UsageInfo{PromptTokens: 10, CompletionTokens: 1},
	}}}
	a := New(Args{
		From:      "main",
		To:        "feature",
		LLMClient: client,
		Model:     "fake",
		Session:   sess,
		Template: template.Template{
			MaxTokens:           100000,
			MaxToolRequestTimes: 1,
			MainTask: template.LlmConversation{
				Messages: []template.ChatMessage{{Role: "user", Content: "Review {{diffs}}"}},
			},
		},
	})
	diff := model.Diff{NewPath: "needs-review.go", OldPath: "needs-review.go", Diff: "+x", Insertions: 1}
	a.diffs = []model.Diff{diff}
	a.currentDate = "2025-06-26 10:00"

	_, err := a.dispatchSubtasks(context.Background())
	if err == nil || !strings.Contains(err.Error(), "all 1 file review(s) failed") {
		t.Fatalf("expected all-failed error, got %v", err)
	}
	if client.calls != 1 {
		t.Fatalf("LLM calls = %d, want 1", client.calls)
	}
	// The runner also records the spent round budget, with its incomplete
	// verdict; the subtask_error is the failure diagnostic this test is about.
	var limitWarnings, subtaskErrors []AgentWarning
	for _, w := range a.Warnings() {
		switch w.Type {
		case reviewtask.WarningReviewLimitReached:
			limitWarnings = append(limitWarnings, w)
		case "subtask_error":
			subtaskErrors = append(subtaskErrors, w)
		}
	}
	if len(limitWarnings) != 1 || !strings.Contains(limitWarnings[0].Message, "did not complete the task") {
		t.Fatalf("limit warnings = %+v, want one incomplete verdict", limitWarnings)
	}
	if len(subtaskErrors) != 1 || subtaskErrors[0].File != diff.NewPath {
		t.Fatalf("subtask errors = %+v, want one for %s", subtaskErrors, diff.NewPath)
	}
	sess.Finalize()

	state, err := session.LoadResumeState(repoDir, sess.SessionID)
	if err != nil {
		t.Fatalf("LoadResumeState: %v", err)
	}
	if state.CompletedCount() != 0 {
		t.Fatalf("CompletedCount = %d, want 0", state.CompletedCount())
	}
	fp := reviewItemFingerprint(session.ReviewModeRange, diff)
	if _, ok := state.Item(fp); ok {
		t.Fatal("incomplete main task was recorded as a reusable checkpoint")
	}
	summary, items, err := session.LoadDetail(repoDir, sess.SessionID)
	if err != nil {
		t.Fatalf("LoadDetail: %v", err)
	}
	if summary.CompletedFiles != 0 || summary.FailedFiles != 1 {
		t.Fatalf("summary counts = completed %d failed %d, want completed 0 failed 1", summary.CompletedFiles, summary.FailedFiles)
	}
	if len(items) != 1 || items[0].Type != "failed" || !strings.Contains(items[0].Error, "main_task did not complete") {
		t.Fatalf("items = %+v, want one incomplete-main failed item", items)
	}
}

func TestDispatchSubtasks_IncompleteMainTaskMarksPartialFailure(t *testing.T) {
	emptyContent := ""
	client := &fakeAgentClient{responses: []*llm.ChatResponse{
		agentTaskDoneResponse(),
		{
			Choices: []llm.Choice{{Message: llm.ResponseMessage{Content: &emptyContent}}},
			Model:   "fake",
			Usage:   &llm.UsageInfo{PromptTokens: 10, CompletionTokens: 1},
		},
	}}
	a := New(Args{
		MainToolDefs:   []llm.ToolDef{{Type: "function", Function: llm.FunctionDef{Name: "task_done"}}},
		From:           "main",
		To:             "feature",
		LLMClient:      client,
		Model:          "fake",
		MaxConcurrency: 1,
		Template: template.Template{
			MaxTokens:           100000,
			MaxToolRequestTimes: 1,
			MainTask: template.LlmConversation{
				Messages: []template.ChatMessage{{Role: "user", Content: "Review {{diffs}}"}},
			},
		},
	})
	a.diffs = []model.Diff{
		{NewPath: "complete.go", OldPath: "complete.go", Diff: "+x", Insertions: 1},
		{NewPath: "incomplete.go", OldPath: "incomplete.go", Diff: "+y", Insertions: 1},
	}
	a.currentDate = "2025-06-26 10:00"

	_, err := a.dispatchSubtasks(context.Background())
	if err != nil {
		t.Fatalf("one completed file should keep the review partial, got %v", err)
	}
	var subtaskErrors []AgentWarning
	for _, w := range a.Warnings() {
		if w.Type == "subtask_error" {
			subtaskErrors = append(subtaskErrors, w)
		}
	}
	if len(subtaskErrors) != 1 || subtaskErrors[0].File != "incomplete.go" {
		t.Fatalf("subtask errors = %+v, want one for incomplete.go", subtaskErrors)
	}
}

func TestDispatchSubtasks_AllDeleted(t *testing.T) {
	client := &fakeAgentClient{}
	a := New(Args{
		LLMClient: client,
		Model:     "fake",
		Template: template.Template{
			MaxTokens:           100000,
			MaxToolRequestTimes: 5,
			MainTask: template.LlmConversation{
				Messages: []template.ChatMessage{
					{Role: "user", Content: "Review {{diffs}}"},
				},
			},
		},
	})

	a.diffs = []model.Diff{
		{NewPath: "removed.go", IsDeleted: true},
	}
	a.currentDate = "2025-06-26 10:00"

	comments, err := a.dispatchSubtasks(context.Background())
	if err != nil {
		t.Fatalf("dispatchSubtasks: %v", err)
	}
	if len(comments) != 0 {
		t.Errorf("expected 0 comments for deleted file, got %d", len(comments))
	}
	if client.calls != 0 {
		t.Errorf("expected 0 LLM calls, got %d", client.calls)
	}
}

func TestAgent_TokenAccumulation(t *testing.T) {
	client := &fakeAgentClient{responses: []*llm.ChatResponse{
		agentTaskDoneResponse(),
	}}

	a := New(Args{
		MainToolDefs: []llm.ToolDef{{Type: "function", Function: llm.FunctionDef{Name: "task_done"}}},
		LLMClient:    client,
		Model:        "fake",
		Template: template.Template{
			MaxTokens:           100000,
			MaxToolRequestTimes: 10,
			MainTask: template.LlmConversation{
				Messages: []template.ChatMessage{
					{Role: "user", Content: "Review {{diffs}}"},
				},
			},
		},
	})
	a.diffs = []model.Diff{
		{NewPath: "a.go", Diff: "+x", Insertions: 1},
	}
	a.currentDate = "2025-06-26 10:00"

	_, err := a.dispatchSubtasks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if a.TotalInputTokens() != 10 {
		t.Errorf("TotalInputTokens = %d, want 10", a.TotalInputTokens())
	}
	if a.TotalOutputTokens() != 5 {
		t.Errorf("TotalOutputTokens = %d, want 5", a.TotalOutputTokens())
	}
}

func TestScopedFilterDecision(t *testing.T) {
	const reject = "report_incorrect_comments"
	const approve = "approve_all_comments"
	for _, tc := range []struct {
		name, tool, args, text string
		want                   int
	}{
		{"explicit approval", approve, "{}", "", 0},
		{"approval with reason", approve, `{"reason":"c-0 is supported by the diff."}`, "", 0},
		{"approval with blank reason", approve, `{"reason":" "}`, "", -1},
		{"approval with structured reason", approve, `{"reason":{"comment_ids":["c-0"]}}`, "", -1},
		{"approval with reason and removals", approve, `{"reason":"keep","comment_ids":["c-0"]}`, "", -1},
		{"approval with explanation", approve, `{"analysis":["both supported"]}`, "", 0},
		{"approval redundant empty ids", approve, `{"comment_ids":[]}`, "", 0},
		{"approval encoded empty ids", approve, `{"analysis":"both supported","comment_ids":"[ ]"}`, "", 0},
		{"approval encoded conflict", approve, `{"comment_ids":"[\"c-1\"]"}`, "", -1},
		{"approval null ids", approve, `{"comment_ids":null}`, "", -1},
		{"approval encoded null", approve, `{"comment_ids":"null"}`, "", -1},
		{"approval duplicate keys", approve, `{"comment_ids":["c-1"],"comment_ids":[]}`, "", -1},
		{"removal encoded ids", reject, `{"analysis":"unsupported","comment_ids":"[\"c-1\"]"}`, "", 1},
		{"removal encoded unknown", reject, `{"analysis":"unsupported","comment_ids":"[\"c-8\"]"}`, "", -1},
		{"removal duplicate keys", reject, `{"analysis":"unsupported","comment_ids":["c-0"],"comment_ids":["c-1"]}`, "", -1},
		{"removal mixed aliases", reject, `{"analysis":"unsupported","comment_ids":["c-1"],"incorrect_comment_ids":["c-0"]}`, "", -1},
		{"invalid approval", approve, "null", "[]", -1},
		{"contradictory approval", approve, `{"comment_ids":["c-0"]}`, "", -1},
		{"wrong decision tool", "file_read", "{}", "[]", -1},
		{"missing analysis", reject, `{"comment_ids":["c-0"]}`, "", -1},
		{"empty analysis", reject, `{"analysis":[" "],"comment_ids":["c-0"]}`, "", -1},
		{"empty removals", reject, `{"analysis":["remove"],"comment_ids":[]}`, "", -1},
		{"suffix", reject, `{"analysis":["remove"],"comment_ids":["c-0tail"]}`, "", -1},
		{"duplicate", reject, `{"analysis":["remove"],"comment_ids":["c-0","c-0"]}`, "", -1},
		{"partial invalid", reject, `{"analysis":["remove"],"comment_ids":["c-1","c-2"]}`, "", -1},
		{"combined analysis", reject, `{"analysis":"c-0 supported\n\nc-1 preference","comment_ids":["c-1"]}`, "", 1},
		{"blank explanation", reject, `{"analysis":" \n","comment_ids":["c-1"]}`, "", -1},
		{"object explanation", reject, `{"analysis":{"reason":"remove"},"comment_ids":["c-1"]}`, "", -1},
		{"mixed explanation", reject, `{"analysis":["remove",42],"comment_ids":["c-1"]}`, "", -1},
		{"combined invalid ids", reject, `{"analysis":"remove","comment_ids":["c-1","c-9"]}`, "", -1},
		{"valid last id", reject, `{"analysis":["remove"],"comment_ids":["c-1"]}`, "", 1},
		{"invalid JSON", reject, "{", "[]", -1},
		{"null text", "", "", "null", -1},
		{"text with invalid id", "", "", `["c-1","c--1"]`, -1},
		{"bare text removal", "", "", `["c-1"]`, -1},
		{"bare text approval", "", "", "[]", -1},
		{"fenced text removal", "", "", "```json\n[\"c-1\"]\n```", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []llm.ToolCall
			if tc.tool != "" {
				calls = []llm.ToolCall{{Function: llm.FunctionCall{Name: tc.tool, Arguments: tc.args}}}
			}
			got, correction := parseFilterDecision(calls, tc.text, 2, true)
			if len(calls) == 0 && correction != missingDecision {
				t.Fatalf("expected explicit decision correction, got %q", correction)
			}
			_, last := got[1]
			if (tc.want < 0) != (got == nil) || tc.want >= 0 && (len(got) != tc.want || last != (tc.want == 1)) {
				t.Fatalf("unexpected decision: %#v", got)
			}
		})
	}
}

func TestResolveConflictingFindings(t *testing.T) {
	const keep = `{"id":"c-1","decision":"keep","reason":"second issue is independently supported"}`
	const remove = `{"id":"c-0","decision":"remove","reason":"first claim contradicted"}`
	for _, tc := range []struct {
		name, rows string
		ok         bool
	}{
		{"different verdicts", keep + "," + remove, true},
		{"missing", remove, false},
		{"duplicate", keep + "," + keep, false},
		{"unknown", keep + `,{"id":"c-2","decision":"remove","reason":"not a candidate"}`, false},
		{"unresolved", keep + `,{"id":"c-0","decision":"unresolved","reason":"missing evidence"}`, false},
		{"blank", keep + `,{"id":"c-0","decision":"remove","reason":" "}`, false},
		{"duplicate key", keep + `,{"id":"c-0","decision":"keep","decision":"remove","reason":"contradictory"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := llm.ToolCall{Function: llm.FunctionCall{Name: "resolve_review_conflict", Arguments: `{"decisions":[` + tc.rows + `]}`}}
			got := resolveFilterConflict([]llm.ToolCall{call}, 2)
			if !tc.ok && got != nil {
				t.Fatalf("partial decision applied %v", got)
			}
			if _, removed := got[0]; tc.ok && (!removed || len(got) != 1) {
				t.Fatalf("wrong removal %v", got)
			}
			if resolveFilterConflict([]llm.ToolCall{call, call}, 2) != nil {
				t.Fatal("competing resolutions accepted")
			}
		})
	}
}

func TestQuickRoundAndPendingBatches(t *testing.T) {
	setTestHome(t, t.TempDir())
	tpl := budgetAgentTestTemplate()
	tpl.MaxReviewRounds = 2
	tpl.ApplyQuickScope()
	g := FileGroup{Diffs: []model.Diff{{NewPath: "x.go", OldPath: "x.go", Diff: "@@ -1 +1 @@\n-return n <= 10\n+return n < 10"}}}
	done := agentTaskDoneResponse()
	done.Choices[0].Message.ToolCalls[0].Function.Arguments = `{"state":"DONE","assessments":[{"path":"x.go","assessment":"checked boundary"}]}`
	decision := func(rows string) *llm.ChatResponse {
		resp := agentTaskDoneResponse()
		resp.Choices[0].Message.ToolCalls[0].Function = llm.FunctionCall{Name: "verify_findings", Arguments: `{"decisions":[` + rows + `]}`}
		return resp
	}
	const verified = `{"id":"c-0","decision":"verified","reason":"boundary changed","change":"+return n < 10","witness":"return n <= 10"}`
	first := decision(verified + `,{"id":"c-1","decision":"disproven","reason":"guard present"},{"id":"c-2","decision":"unresolved","reason":"missing caller"}`)
	for _, mode := range []string{"execution", "sequential batches"} {
		t.Run(mode, func(t *testing.T) {
			client := &fakeAgentClient{responses: []*llm.ChatResponse{done, first, done, first}}
			a := New(Args{Quick: true, ScopedGroups: true, Template: tpl, LLMClient: client,
				ReviewMode: session.ReviewModeRange, SealedInput: &diff.InputResolution{ResolvedHead: strings.Repeat("a", 40)},
				MainToolDefs: []llm.ToolDef{{Type: "function", Function: llm.FunctionDef{Name: "task_done"}}}})
			t.Cleanup(func() { _ = a.Session().Finalize() })
			for _, claim := range []string{"supported", "rejected", "open"} {
				a.pending.Add(model.LlmComment{Path: "x.go", Content: claim})
			}
			if mode == "execution" {
				ok, stop, err := a.executeGroupSubtask(t.Context(), g)
				got := a.args.CommentCollector.Comments()
				if err != nil || !ok || stop != nil || client.calls != 2 || len(got) != 1 || got[0].Content != "supported" || tpl.ReviewRounds() != 2 {
					t.Fatalf("ok=%v stop=%v err=%v calls=%d comments=%v", ok, stop, err, client.calls, got)
				}
				return
			}
			client.responses = []*llm.ChatResponse{first, decision(verified)}
			a.pending.Add(model.LlmComment{Path: "other.go", Content: "unrelated"})
			a.args.CommentCollector.Add(model.LlmComment{Path: "x.go", Content: "prior"})
			verify := func() bool {
				counts := map[string]int{"x.go": a.args.CommentCollector.Snapshot()}
				return a.filterGroupRound(t.Context(), g, counts, counts, "", "", nil, false)
			}
			if !verify() {
				t.Fatal("confirmed offset hid pending candidates")
			}
			a.pending.Add(model.LlmComment{Path: "x.go", Content: "fresh"})
			if !verify() || !verify() || client.calls != 2 {
				t.Fatalf("expected one verification per nonempty batch, got %d", client.calls)
			}
			got := a.args.CommentCollector.Comments()
			left := a.pending.Comments()
			if len(got) != 3 || got[0].Content != "prior" || got[1].Content != "supported" || got[2].Content != "fresh" || len(left) != 1 || left[0].Path != "other.go" {
				t.Fatalf("confirmed=%v pending=%v", got, left)
			}
		})
	}
}

func TestRevisionReuse(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OCR_HOME", dir)
	id := "11111111-1111-4111-8111-111111111111"
	old, head, base := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	a := New(Args{RepoDir: dir, From: base, To: "pr", Quick: true, ScopedGroups: true, Model: "m", Provider: "p", CommentCollector: tool.NewCommentCollector()})
	defer a.session.Finalize()
	a.repoRemoteIdentity = "origin"
	a.inputResolution.ResolvedBase = base
	a.inputResolution.ResolvedHead = head
	changes := []model.Diff{}
	m := session.RunManifest{SchemaVersion: session.ManifestSchemaVersion, RunID: id, Operation: session.OperationReview, TerminalState: session.StatePartial,
		Input:     session.ManifestInput{Mode: session.InputModeRange, ResolvedBase: base, ResolvedHead: old},
		Execution: session.ManifestExecution{Provider: "p", Model: "m", RuntimeConfigSHA256: a.runtimeConfigSHA256()}}
	m.Repository.IdentitySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("origin")))
	journal, _ := session.SessionFilePath(dir, id)
	if err := os.MkdirAll(filepath.Dir(journal), 0700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, name := range []string{"clean", "related", "changed", "failed", "finding"} {
		d := model.Diff{OldPath: name, NewPath: name, Diff: "+a"}
		fp := reviewItemFingerprint(session.ReviewModeRange, d)
		item := session.CoverageItem{Fingerprint: fp, Path: name, ItemID: fp}
		m.Coverage.Selected = append(m.Coverage.Selected, item)
		if name != "failed" {
			m.Coverage.Completed = append(m.Coverage.Completed, item)
		} else {
			m.Coverage.Failed = append(m.Coverage.Failed, item)
		}
		row := map[string]any{"type": "review_item_done", "sessionId": id, "filePath": name, "oldPath": name, "newPath": name, "fingerprint": fp}
		if name == "finding" {
			row["comments"] = []model.LlmComment{{Path: name, Content: "recheck"}}
		}
		if err := enc.Encode(row); err != nil {
			t.Fatal(err)
		}
		if name == "changed" {
			d.Diff = "+b"
		}
		changes = append(changes, d)
	}
	if err := enc.Encode(map[string]any{"type": "session_end", "sessionId": id, "run_manifest": m}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journal, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "paths.json")
	t.Setenv("OCR_REVISION_PATHS", file)
	t.Setenv("OCR_REVISION_SESSION", id)
	t.Setenv("OCR_REVISION_HEAD", old)
	if err := os.WriteFile(file, []byte(`["clean","changed","failed","finding"]`), 0600); err != nil {
		t.Fatal(err)
	}
	a.args.Model = "other"
	if a.revisionParent() != nil {
		t.Fatal("model drift")
	}
	a.args.Model = "m"
	a.repoRemoteIdentity = "elsewhere"
	if a.revisionParent() != nil {
		t.Fatal("repository drift")
	}
	a.repoRemoteIdentity = "origin"
	got := a.applyResume(changes)
	if len(got) != 4 || got[0].NewPath != "related" || a.resumeInfo.ReusedFiles != 1 {
		t.Fatalf("expected only clean reuse: %+v", got)
	}
}
