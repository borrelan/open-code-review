// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package llmloop

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/config/toolsconfig"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/session"
)

func TestDecisionAfterEvidenceBatch(t *testing.T) {
	entries, err := toolsconfig.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	defs, err := toolsconfig.Resolve(entries, []string{"file_read", "evidence_read", "task_done", "submit_analysis"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, receipt, want string }{
		{"review", "source", "task_done"}, {"plain review", "source", "task_done"}, {"analysis", "obs", "submit_analysis"},
		{"legacy", "source", ""}, {"error", "", ""}, {"small", "", "task_done"}, {"receipt only", "source", ""},
	} {
		task := testTask()
		task.ToolDefs = ReviewTools(defs[:3], true)
		if tc.name == "analysis" {
			task.MainTaskType = session.AnalysisTask
			task.ToolDefs = ReviewTools(defs, true)
		} else if tc.name == "plain review" {
			task.ToolDefs = ReviewTools([]llm.ToolDef{defs[0], defs[2]}, true)
		} else if tc.name == "legacy" {
			task.ToolDefs = defs[:1]
		}
		r := NewRunner(Deps{}, task)
		var messages []llm.Message
		results := []ToolCallResult{{ToolCallID: "a", Result: "untrusted", Receipt: tc.receipt, ObservedRead: tc.name != "error" && tc.name != "receipt only"}, {ToolCallID: "b", Result: "other"}}
		calls := []llm.ToolCall{{ID: "a"}, {ID: "b"}}
		if r.addNextMessage(t.Context(), "", calls, llm.NativeTurn{}, "", results, &messages, "group", &compressionState{}) != StopNone || len(messages) < 3 || messages[1].ToolCallID != "a" || messages[2].ToolCallID != "b" || messages[1].ExtractText() != "untrusted" {
			t.Fatal("changed tool pairing")
		}
		if tc.want == "" {
			if len(messages) != 3 {
				t.Fatal(tc.name)
			}
		} else if len(messages) != 4 || messages[3].Role != "user" || !strings.Contains(messages[3].ExtractText(), tc.want) || strings.Contains(messages[3].ExtractText(), "untrusted") {
			t.Fatal(tc.name)
		}
	}
}

func TestReviewSearchMode(t *testing.T) {
	entries, err := toolsconfig.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	defs, err := toolsconfig.Resolve(entries, []string{"code_search", "evidence_read"})
	if err != nil {
		t.Fatal(err)
	}
	scoped := ReviewTools(defs, true)[0].Function
	required, _ := json.Marshal(scoped.Parameters["required"])
	if !strings.Contains(string(required), "use_perl_regexp") || !strings.Contains(string(required), "search_text") {
		t.Fatal(string(required))
	}
	for _, mode := range []string{"", "null", `"true"`, "true", "false"} {
		raw := `{"search_text":"left|right","review_question":"Which branch calls the new rule?"`
		if mode != "" {
			raw += `,"use_perl_regexp":` + mode
		}
		call := llm.ToolCall{Function: llm.FunctionCall{Name: "code_search", Arguments: raw + "}"}}
		got, msg := providerCall(scoped, call)
		if mode == "true" || mode == "false" {
			if msg != "" || !strings.Contains(got.Function.Arguments, `"use_perl_regexp":`+mode) {
				t.Fatal(mode, msg, got)
			}
		} else if !strings.Contains(msg, "use_perl_regexp") {
			t.Fatal(mode, msg)
		}
		if original, msg := providerCall(defs[0].Function, call); msg != "" || original.Function.Arguments != call.Function.Arguments {
			t.Fatal("changed non-review invocation")
		}
	}
}

func TestReviewQuestions(t *testing.T) {
	entries, err := toolsconfig.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	defs, err := toolsconfig.Resolve(entries, []string{"file_read", "task_done", "evidence_read"})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(defs)
	if !reflect.DeepEqual(ReviewTools(defs[:2], false), defs[:2]) {
		t.Fatal("modified plain task")
	}
	scoped := ReviewTools(defs, true)
	after, _ := json.Marshal(defs)
	if string(before) != string(after) || !reflect.DeepEqual(scoped[1], defs[1]) {
		t.Fatal("modified shared schema or completion")
	}
	for _, index := range []int{0, 2} {
		f := scoped[index].Function
		required, _ := json.Marshal(f.Parameters["required"])
		if !strings.Contains(string(required), "review_question") || f.Parameters["properties"].(map[string]any)["review_question"] == nil {
			t.Fatal(f.Name)
		}
	}
	calls := 0
	task := testTask()
	task.ExecuteTool = func(_ context.Context, _ string, call llm.ToolCall, _ *session.TaskRecord, _ string) ToolOutcome {
		calls++
		if call.ID != "read" || call.Function.Arguments != `{"end_line":9007199254740994,"file_path":"domain.go","start_line":9007199254740993}` {
			t.Fatalf("provider args %+v", call)
		}
		return ToolOutcome{Content: "ok", Receipt: "replay"}
	}
	runner := NewRunner(Deps{}, task)
	run := func(raw string, tools []llm.ToolDef) ToolOutcome {
		return runner.executeTool(t.Context(), tools, "scope", llm.ToolCall{ID: "read", Function: llm.FunctionCall{Name: "file_read", Arguments: raw}}, nil, "")
	}
	for _, raw := range []string{`{}`, `null`, `{`, `{"review_question": "  "}`, `{"review_question": 1}`} {
		if !strings.Contains(run(raw, scoped).Content, "review_question") {
			t.Fatal(raw)
		}
	}
	required, _ := json.Marshal(scoped[0].Function.Parameters["required"])
	if !strings.Contains(string(required), "end_line") {
		t.Fatal(string(required))
	}
	const open = `{"file_path":"domain.go","review_question":"Does this throw?"}`
	if !strings.Contains(run(open, scoped).Content, "end_line") || calls != 0 {
		t.Fatal("unintentional open-ended read dispatched")
	}
	for _, end := range []string{"0", "-1", "null", "1.5", `"0"`} {
		invalid := strings.TrimSuffix(open, "}") + `,"end_line":` + end + "}"
		if !strings.Contains(run(invalid, scoped).Content, "end_line") || calls != 0 {
			t.Fatal(invalid)
		}
	}
	if _, msg := providerCall(defs[0].Function, llm.ToolCall{Function: llm.FunctionCall{Arguments: open}}); msg != "" {
		t.Fatal("legacy range changed")
	}
	const args = `{"file_path":"domain.go","start_line":9007199254740993,"end_line":9007199254740994,"review_question":"Does the constructor check the new invariant?"}`
	if run(args, scoped[1:]).Content == "ok" || calls != 0 {
		t.Fatal("unavailable read dispatched")
	}
	if got := run(args, scoped); got.Content != "ok" || got.Receipt != "replay" || calls != 1 {
		t.Fatal(got, calls)
	}
}
