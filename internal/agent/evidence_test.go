// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/config/rules"
	"github.com/alibaba/open-code-review/internal/config/template"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/tool"
)

func testLocalEvidence(t *testing.T, message string) *evidence.Bundle {
	t.Helper()
	bundle, err := evidence.New(strings.Repeat("a", 40), strings.Repeat("b", 40), []evidence.Check{{
		Tool: "fixture-lint", Version: "1", ReportSHA256: strings.Repeat("c", 64), Status: "completed",
		Findings: []evidence.Finding{
			{RuleID: "relevant-rule", Path: "example.go", StartLine: 1, EndLine: 1, Level: "warning", Message: message},
			{RuleID: "other-rule", Path: "other.go", StartLine: 1, EndLine: 1, Level: "warning", Message: "OTHER_FILE_SENTINEL"},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func TestLocalEvidenceIsScopedAndPreservesDefaultMessages(t *testing.T) {
	a := &Agent{}
	message := template.ChatMessage{Role: "user", Content: "Review {{diffs}}"}
	a.args.Template.MainTask.Messages = []template.ChatMessage{message}
	a.args.Template.PlanTask = &template.LlmConversation{Messages: []template.ChatMessage{message}}
	files := []model.Diff{{OldPath: "example.go", NewPath: "example.go"}}
	if got := a.buildMainTaskMessages(files, "", "", "change", "", ""); len(got) != 1 || got[0].ExtractText() != "Review change" {
		t.Fatalf("absent evidence changed default input: %+v", got)
	}
	a.args.LocalEvidence = testLocalEvidence(t, "RELEVANT_FILE_SENTINEL")
	for _, messages := range [][]llm.Message{
		a.buildMainTaskMessages(files, "", "", "change", "", ""),
		a.buildGroupPlanMessages(files, "change", "", ""),
	} {
		if len(messages) != 2 || messages[0].ExtractText() != "Review change" {
			t.Fatalf("evidence replaced source input: %+v", messages)
		}
		text := messages[1].ExtractText()
		if !strings.Contains(text, "RELEVANT_FILE_SENTINEL") || strings.Contains(text, "OTHER_FILE_SENTINEL") {
			t.Fatalf("unexpected group evidence: %s", text)
		}
	}
}

func TestSelectedContextOnlyForPinnedScatteredChanges(t *testing.T) {
	a := &Agent{args: Args{ReviewMode: session.ReviewModeRange, SealedInput: &diff.InputResolution{ResolvedHead: strings.Repeat("b", 40)}, LocalEvidence: testLocalEvidence(t, "finding"), Template: template.Template{MaxTokens: 200000}}}
	const patch = "@@ -3 +3 @@\n-x\n+y\n@@ -9 +9 @@\n-a\n+b"
	files := []model.Diff{{NewPath: "data.json", OldPath: "data.json", Diff: patch, NewFileContent: "FULL_CONTENT"}}
	messages := []llm.Message{llm.NewTextMessage("user", patch)}
	if got := a.appendSelectedContext(messages, files); len(got) != 2 || !strings.Contains(got[1].ExtractText(), "FULL_CONTENT") || got[0].ExtractText() != patch {
		t.Fatalf("missing context: %v", got)
	}
	for _, variant := range []string{"workspace", "missing", "protected", "excluded", "oversize", "single", "new", "no-room", "binary", "wrong-ref"} {
		ctx := &Agent{args: a.args}
		d := files[0]
		switch variant {
		case "workspace":
			ctx.args.ReviewMode = session.ReviewModeWorkspace
		case "missing":
			ctx.args.LocalEvidence = nil
		case "protected":
			d.NewPath = ".env.example"
		case "excluded":
			ctx.args.FileFilter = &rules.FileFilter{Exclude: []string{"data.json"}}
		case "oversize":
			d.NewFileContent = strings.Repeat("x", localEvidencePromptBytes+1)
		case "single":
			d.Diff = "@@ -1 +1 @@\n-x\n+y"
		case "new":
			d.IsNew = true
		case "no-room":
			ctx.args.Template.MaxTokens = 1
		case "binary":
			d.IsBinary = true
		case "wrong-ref":
			ctx.args.SealedInput = &diff.InputResolution{ResolvedHead: strings.Repeat("c", 40)}
		}
		if got := ctx.appendSelectedContext(messages, []model.Diff{d}); len(got) != 1 {
			t.Errorf("unexpected context %s", variant)
		}
	}
}

func TestLocalEvidenceParticipatesInResumeRuleIdentity(t *testing.T) {
	plain := &Agent{}
	if plain.ruleConfigSHA256() != emptySHA256() {
		t.Fatal("absent evidence changed the historical empty rule identity")
	}
	first := &Agent{args: Args{LocalEvidence: testLocalEvidence(t, "first finding")}}
	changed := &Agent{args: Args{LocalEvidence: testLocalEvidence(t, "changed finding")}}
	if first.ruleConfigSHA256() == plain.ruleConfigSHA256() || first.ruleConfigSHA256() == changed.ruleConfigSHA256() {
		t.Fatal("resume could reuse a checkpoint across changed analyzer evidence")
	}
}

type handoffClient struct {
	requests  []string
	reconcile bool
	retract   bool
}

func (c *handoffClient) CompletionsWithCtx(_ context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
	var b strings.Builder
	for _, m := range req.Messages {
		b.WriteString(m.ExtractText())
	}
	c.requests = append(c.requests, b.String())
	name, args := "task_done", "{}"
	switch len(c.requests) {
	case 1:
		name, args = "file_read_diff", `{"path_array":["caller.go"]}`
	case 2:
		name, args = "code_comment", `{"comments":[{"path":"example.go","content":"guard missing at caller"}]}`
	case 4:
		name = "approve_all_comments"
	case 5:
		if c.reconcile || c.retract {
			name, args = "file_read_diff", `{"path_array":["guard.go"]}`
		}
	case 6:
		if c.reconcile {
			name, args = "code_comment", `{"comments":[{"path":"example.go","content":"guard exists but misses negative values"}]}`
		}
	case 7:
		if c.retract {
			name, args = "report_incorrect_comments", `{"analysis":["c-0 contradicted"],"comment_ids":["c-0"]}`
		}
	case 8:
		if c.reconcile {
			name, args = "report_incorrect_comments", `{"analysis":["c-0 contradicted","c-1 supported"],"comment_ids":["c-0"]}`
		}
	}
	return &llm.ChatResponse{Choices: []llm.Choice{{FinishReason: "tool_calls", Message: llm.ResponseMessage{Role: "assistant", ToolCalls: []llm.ToolCall{{ID: name, Type: "function", Function: llm.FunctionCall{Name: name, Arguments: args}}}}}}}, nil
}

func newHandoffAgent(t *testing.T, mode string, client *handoffClient, rounds int) (*Agent, FileGroup) {
	t.Helper()
	tpl := budgetAgentTestTemplate()
	tpl.MaxReviewRounds = rounds
	tpl.MainTask.Messages[1].Content += " {{confirmed_comments}}"
	tpl.ReviewFilterTask = &template.LlmConversation{Messages: []template.ChatMessage{{Role: "user", Content: "filter {{comments}} {{diff}}"}}}
	collector := tool.NewCommentCollector()
	reg := tool.NewRegistry()
	reg.Register(tool.NewFileReadDiff(tool.NewDiffMap(map[string]string{"caller.go": "+CALLER_PROOF", "guard.go": "+if value == 0"})))
	reg.Register(&tool.CodeCommentProvider{Collector: collector})
	reg.Freeze()
	var defs []llm.ToolDef
	for _, name := range []string{"file_read_diff", "code_comment", "task_done"} {
		defs = append(defs, llm.ToolDef{Type: "function", Function: llm.FunctionDef{Name: name}})
	}
	a := New(Args{
		MainToolDefs: defs, ReviewMode: mode,
		SealedInput: &diff.InputResolution{ResolvedHead: strings.Repeat("b", 40), ResolvedBase: strings.Repeat("a", 40)},
		Model:       "fake", Template: tpl, LLMClient: client, Tools: reg, CommentCollector: collector,
		SystemRule: &rules.SystemRule{DefaultRule: "RULE_PROOF"}, LocalEvidence: testLocalEvidence(t, "LOCAL_PROOF"),
	})
	t.Cleanup(func() { _ = a.Session().Finalize() })
	return a, FileGroup{Diffs: []model.Diff{{NewPath: "example.go", OldPath: "example.go", Diff: "+FULL_DIFF", Insertions: 1}}}
}

func TestGroupReadHandoff(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, mode := range []string{session.ReviewModeRange, session.ReviewModeCommit, session.ReviewModeWorkspace} {
		t.Run(mode, func(t *testing.T) {
			client := &handoffClient{}
			a, g := newHandoffAgent(t, mode, client, 2)
			ok, stop, err := a.executeGroupSubtask(context.Background(), g)
			if !ok || stop != nil || err != nil || len(client.requests) != 5 {
				t.Fatalf("completed=%v stop=%v err=%v requests=%q", ok, stop, err, client.requests)
			}
			for _, i := range []int{3, 4} {
				msg := client.requests[i]
				if strings.Contains(msg, "CALLER_PROOF") != (mode != session.ReviewModeWorkspace) || !strings.Contains(msg, "FULL_DIFF") || !strings.Contains(msg, "LOCAL_PROOF") || strings.Contains(msg, "OTHER_FILE_SENTINEL") {
					t.Fatalf("request %d: %s", i, msg)
				}
			}
			if !strings.Contains(client.requests[3], "RULE_PROOF") || !strings.Contains(client.requests[3], "guard missing") || strings.Contains(client.requests[0], "CALLER_PROOF") {
				t.Fatal(client.requests)
			}
			g.Diffs[0].NewPath = "other.go"
			if _, _, err := a.executeGroupSubtask(context.Background(), g); err != nil || len(client.requests) != 6 || strings.Contains(client.requests[5], "CALLER_PROOF") {
				t.Fatalf("cross-group carryover: %v %q", err, client.requests)
			}
		})
	}
}

func TestGroupFilterReconcilesPriorClaim(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, retract := range []bool{false, true} {
		client := &handoffClient{reconcile: !retract, retract: retract}
		a, g := newHandoffAgent(t, session.ReviewModeRange, client, 3)
		collector := a.args.CommentCollector
		collector.Add(model.LlmComment{Path: "example.go", Content: "pregroup finding"})
		ok, stop, err := a.executeGroupSubtask(context.Background(), g)
		if retract {
			got := collector.Comments()
			if !ok || stop != nil || err != nil || len(client.requests) != 7 || len(got) != 1 || got[0].Content != "pregroup finding" || !strings.Contains(client.requests[6], "if value == 0") {
				t.Fatalf("retraction failed: %+v calls=%d", got, len(client.requests))
			}
			continue
		}
		if !ok || stop != nil || err != nil || len(client.requests) != 9 {
			t.Fatalf("group completion %v %v %v calls=%d", ok, stop, err, len(client.requests))
		}
		filter, next := client.requests[7], client.requests[8]
		if strings.Contains(filter, "pregroup finding") || !strings.Contains(filter, "guard missing") || !strings.Contains(filter, "misses negative") || !strings.Contains(filter, "if value == 0") || !strings.Contains(filter, "c-1") {
			t.Fatal(filter)
		}
		got := collector.Comments()
		if len(got) != 2 || got[0].Content != "pregroup finding" || !strings.Contains(got[1].Content, "misses negative") || strings.Contains(next, "guard missing") || !strings.Contains(next, "misses negative") {
			t.Fatalf("survivors=%v next=%s", got, next)
		}
	}
}
