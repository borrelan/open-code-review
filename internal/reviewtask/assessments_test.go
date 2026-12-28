// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package reviewtask

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/tool"
)

func assessmentDeps(client llm.LLMClient) Deps {
	deps := newTestDeps(client)
	deps.ScopedGroups = true
	deps.MainToolDefs = append(deps.MainToolDefs, llm.ToolDef{Type: "function", Function: llm.FunctionDef{Name: "evidence_read"}})
	return deps
}

func TestGroupAssessmentsRetryAndExactCommaPaths(t *testing.T) {
	valid := `{"state":"DONE","assessments":[{"path":"one,two.go","assessment":"Checked changed parser branches and error propagation; no material issue."},{"path":"b.go","assessment":"Checked caller compatibility; finding submitted separately."}]}`
	for _, invalid := range []string{
		`{}`, `{"state":"DONE"}`, `{"state":"DONE","assessments":[]}`,
		`{"state":"DONE","assessments":[{"path":"one,two.go","assessment":"checked"}]}`,
		`{"state":"DONE","assessments":[{"path":"one,two.go","assessment":"checked"},{"path":"one,two.go","assessment":"checked"}]}`,
		`{"state":"DONE","assessments":[{"path":"one","assessment":"checked"},{"path":"b.go","assessment":"checked"}]}`,
		`{"state":"DONE","assessments":[{"path":"one,two.go","assessment":" "},{"path":"b.go","assessment":"checked"}]}`,
		`{"state":"DONE","assessments":[{"path":"one,two.go","assessment":42},{"path":"b.go","assessment":"checked"}]}`,
		`{"state":"OTHER"}`, `{"state":false}`,
	} {
		t.Run(invalid, func(t *testing.T) {
			client := &fakeClient{responses: []*llm.ChatResponse{taskDoneResponseWithArguments(invalid), taskDoneResponseWithArguments(valid)}}
			runner := NewRunner(assessmentDeps(client))
			completed, stop, err := runner.RunMainTaskWithReads(t.Context(), nil, "label,not,paths", nil, "one,two.go", "b.go")
			if err != nil || !completed || stop != llmloop.StopNone || client.calls != 2 {
				t.Fatalf("completion=%v stop=%v calls=%d err=%v", completed, stop, client.calls, err)
			}
			messages := client.requests[1].Messages
			if len(messages) == 0 || !strings.Contains(messages[len(messages)-1].ExtractText(), "Error:") {
				t.Fatal("rejected attestation did not reach model for correction")
			}
		})
	}
}

func TestGroupAssessmentsLegacyFailureAndGrace(t *testing.T) {
	for _, mode := range []string{"legacy", "unscoped", "no-task-done", "failed", "grace"} {
		t.Run(mode, func(t *testing.T) {
			response := taskDoneResponse()
			if mode == "failed" {
				response = taskDoneResponseWithArguments(`{"state":"FAILED"}`)
			}
			client := &fakeClient{responses: []*llm.ChatResponse{response}}
			deps := assessmentDeps(client)
			if mode == "unscoped" {
				deps = newTestDeps(client)
			}
			if mode == "no-task-done" {
				deps.MainToolDefs = deps.MainToolDefs[:1]
				deps.MainToolDefs = append(deps.MainToolDefs, llm.ToolDef{Type: "function", Function: llm.FunctionDef{Name: "evidence_read"}})
			}
			if mode == "grace" {
				deps.Template.MaxToolRequestTimes = 0
			}
			runner := NewRunner(deps)
			if mode == "no-task-done" {
				if runner.assessmentsEnabled {
					t.Fatal("activated without task_done")
				}
				return
			}
			paths := []string{"a.go"}
			if mode == "legacy" {
				paths = nil
			}
			completed, stop, err := runner.RunMainTaskWithReads(t.Context(), nil, "group", nil, paths...)
			if mode == "failed" {
				if err == nil || completed {
					t.Fatalf("FAILED=%v %v", completed, err)
				}
				return
			}
			if mode == "grace" {
				if err != nil || completed || stop != llmloop.StopMaxRounds {
					t.Fatalf("grace=%v %v %v", completed, stop, err)
				}
				return
			}
			if err != nil || !completed {
				t.Fatalf("legacy=%v %v", completed, err)
			}
		})
	}
}

func TestGroupAssessmentsSchemaCopyAndInvocationIsolation(t *testing.T) {
	client := &fakeClient{responses: []*llm.ChatResponse{
		taskDoneResponseWithArguments(`{"state":"DONE","assessments":[{"path":"a.go","assessment":"Checked changed calls."}]}`),
		taskDoneResponseWithArguments(`{"state":"DONE","assessments":[{"path":"a.go","assessment":"Checked changed calls."}]}`),
		taskDoneResponseWithArguments(`{"state":"DONE","assessments":[{"path":"b.go","assessment":"Checked changed types."}]}`), taskDoneResponse(),
	}}
	deps := assessmentDeps(client)
	deps.MainToolDefs[1].Function.Parameters = map[string]any{"type": "object", "properties": map[string]any{"state": map[string]any{"type": "string"}}, "required": []string{"state"}}
	before, _ := json.Marshal(deps.MainToolDefs)
	runner := NewRunner(deps)
	for _, paths := range [][]string{{"a.go"}, {"b.go"}, nil} {
		completed, _, err := runner.RunMainTaskWithReads(t.Context(), nil, "same-label", nil, paths...)
		if err != nil || !completed {
			t.Fatalf("paths=%q completed=%v err=%v", paths, completed, err)
		}
	}
	if client.calls != 4 {
		t.Fatalf("stale group paths accepted: calls=%d", client.calls)
	}
	after, _ := json.Marshal(deps.MainToolDefs)
	if string(before) != string(after) {
		t.Fatal("caller tool schema mutated")
	}
	params := client.requests[0].Tools[1].Function.Parameters
	properties := params["properties"].(map[string]any)
	state := properties["state"].(map[string]any)
	description, _ := state["description"].(string)
	if !strings.Contains(description, "explicit") || strings.Contains(description, "Defaults") {
		t.Fatal("advertise the same explicit completion state required at dispatch")
	}
	if properties["assessments"] == nil || !strings.Contains(client.requests[0].Tools[1].Function.Description, "selected") {
		t.Fatal("scoped schema missing")
	}
	if runner.TotalInputTokens() != 40 {
		t.Fatalf("runner counters changed: %d", runner.TotalInputTokens())
	}
}

func TestScopedFinalCommentRequiresSeparateCompletion(t *testing.T) {
	for _, tc := range []struct {
		name, done   string
		bundle, want bool
	}{
		{"comment only", "", true, false},
		{"missing assessment", `{"state":"DONE"}`, true, false},
		{"plain comment only", "", false, false},
		{"plain missing assessment", `{"state":"DONE"}`, false, false},
		{"plain assessed", `{"state":"DONE","assessments":[{"path":"main.go","assessment":"Checked the assignment and submitted the finding."}]}`, false, true},
		{"assessed", `{"state":"DONE","assessments":[{"path":"main.go","assessment":"Checked the assignment and submitted the finding."}]}`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := graceRoundCommentResponse()
			if tc.done != "" {
				response.Choices[0].Message.ToolCalls = append(response.ToolCalls(), taskDoneResponseWithArguments(tc.done).ToolCalls()...)
			}
			client := &fakeClient{responses: []*llm.ChatResponse{response}}
			deps := assessmentDeps(client)
			if !tc.bundle {
				deps = newTestDeps(client)
				deps.ScopedGroups = true
			}
			deps.Template.MaxToolRequestTimes = 0
			deps.MainToolDefs = append(deps.MainToolDefs, llm.ToolDef{Type: "function", Function: llm.FunctionDef{Name: "code_comment"}})
			deps.Tools.Register(&tool.CodeCommentProvider{Collector: deps.CommentCollector})
			deps.Tools.Freeze()
			runner := NewRunner(deps)
			completed, stop, err := runner.RunMainTaskWithReads(t.Context(), nil, "main.go", nil, "main.go")
			if err != nil || completed != tc.want || stop != llmloop.StopMaxRounds || client.calls != 1 || len(deps.CommentCollector.Comments()) != 1 {
				t.Fatalf("completion=%v stop=%v err=%v calls=%d", completed, stop, err, client.calls)
			}
			messages := client.requests[0].Messages
			prompt := messages[len(messages)-1].ExtractText()
			if !strings.Contains(prompt, "task_done in the same response") || !strings.Contains(prompt, "assessments") || !strings.Contains(prompt, "FAILED") {
				t.Fatal(prompt)
			}
		})
	}
}

func TestAssessmentMustFollowInvestigation(t *testing.T) {
	const done = `{"state":"DONE","assessments":[{"path":"main.go","assessment":"Checked the changed assignment."}]}`
	for _, tc := range []struct {
		name, other  string
		first, final bool
	}{
		{"read before done", "file_read", true, false},
		{"read after done", "file_read", false, false},
		{"unavailable read", "not_available", true, false},
		{"invalid comment", "code_comment", false, false},
		{"two completions", "task_done", true, false},
		{"unavailable in final", "file_read", true, true},
		{"invalid comment in final", "code_comment", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := taskDoneResponseWithArguments(done)
			calls := response.ToolCalls()
			other := llm.ToolCall{ID: "other", Type: "function", Function: llm.FunctionCall{Name: tc.other, Arguments: "{}"}}
			if tc.other == "task_done" {
				other.Function.Arguments = done
			}
			if tc.other == "file_read" {
				other.Function.Arguments = `{"file_path":"main.go","end_line":2,"review_question":"Does the declaration match?"}`
			}
			calls = append(calls, other)
			if tc.first {
				calls[0], calls[1] = calls[1], calls[0]
			}
			response.Choices[0].Message.ToolCalls = calls
			client := &fakeClient{responses: []*llm.ChatResponse{response, taskDoneResponseWithArguments(done)}}
			deps := assessmentDeps(client)
			deps.MainToolDefs = append(deps.MainToolDefs, llm.ToolDef{Type: "function", Function: llm.FunctionDef{Name: "code_comment"}})
			deps.Tools.Register(&tool.CodeCommentProvider{Collector: deps.CommentCollector})
			if tc.final {
				deps.Template.MaxToolRequestTimes = 0
			}
			runner := NewRunner(deps)
			reads := NewReadSnapshot(4096)
			reads.rememberAssessments([]string{"previous accepted assessment"})
			previous := reads.prior
			completed, stop, err := runner.RunMainTaskWithReads(t.Context(), nil, "main.go", reads, "main.go")
			if err != nil {
				t.Fatal(err)
			}
			if tc.final {
				if reads.prior != previous {
					t.Error("rejected final batch overwrote accepted assessments")
				}
				if completed || stop != llmloop.StopMaxRounds || len(client.requests) != 1 {
					t.Fatalf("final completion=%v stop=%v requests=%d", completed, stop, len(client.requests))
				}
				return
			}
			if !strings.Contains(reads.prior, "Checked the changed assignment.") {
				t.Error("corrected completion was not retained")
			}
			if !completed || stop != llmloop.StopNone || len(client.requests) != 2 {
				t.Fatalf("completion=%v stop=%v requests=%d", completed, stop, len(client.requests))
			}
			seen := map[string]string{}
			for _, m := range client.requests[1].Messages {
				if m.Role == "tool" {
					seen[m.ToolCallID] = m.ExtractText()
				}
			}
			if len(seen) != 2 || seen["other"] == "" || !strings.Contains(seen["call_1"], "task_done") || strings.Contains(seen["call_1"], "successfully") {
				t.Fatalf("lost tool results: %v", seen)
			}
			if tc.other == "file_read" && !strings.Contains(seen["other"], "package main") {
				t.Fatal("read evidence did not reach the reviewer")
			}
		})
	}
}

func TestQuickAssessmentAndQuestionCardinality(t *testing.T) {
	paths := []string{"a.go", "b.go"}
	a := map[string]any{"path": "a.go", "assessment": "examined a"}
	b := map[string]any{"path": "b.go", "assessment": "examined b"}
	q := map[string]any{"path": "a.go", "question": "Can the caller send zero?"}
	both := map[string]any{"path": "a.go", "assessment": "examined a", "question": "Who owns this?"}
	for _, items := range [][]any{{a, b, q}, {q, a, b}, {both, b}} {
		if err := validateAssessments(items, paths, true); err != nil {
			t.Fatal(err)
		}
		if validateAssessments(items, paths, false) == nil {
			t.Fatal("normal mode accepted extra question")
		}
	}
	for _, items := range [][]any{{q, b}, {a, b, a}, {q, a, b, q}, {both, q, b}, {a, b, map[string]any{"path": "c.go", "question": "Other?"}}, {a, b, map[string]any{"path": "a.go", "question": " "}}, {a, b, map[string]any{"path": "a.go", "question": strings.Repeat("x", 513)}}, {a, b, map[string]any{"path": "a.go", "question": "why?", "unexpected": true}}} {
		if validateAssessments(items, paths, true) == nil {
			t.Fatal("invalid coverage accepted", items)
		}
	}
}

func TestQuickQuestionRepairReportsActualLength(t *testing.T) {
	for _, n := range []int{512, 513, 802} {
		err := validateAssessments([]any{map[string]any{"path": "x", "assessment": "tested", "question": strings.Repeat("\u754c", n)}}, []string{"x"}, true)
		if n == 512 {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), strconv.Itoa(n)) || !strings.Contains(err.Error(), "512") || !strings.Contains(err.Error(), "shorten") {
			t.Fatal(err)
		}
	}
}
