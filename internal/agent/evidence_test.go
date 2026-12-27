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
	"github.com/alibaba/open-code-review/internal/gitcmd"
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
	plain := &Agent{args: a.args, inputResolution: *a.args.SealedInput}
	plain.args.LocalEvidence = nil
	plain.args.ScopedGroups = true
	for _, mode := range []string{session.ReviewModeRange, session.ReviewModeCommit} {
		plain.args.ReviewMode = mode
		if got := plain.appendSelectedContext(messages, files); len(got) != 2 || !strings.Contains(got[1].ExtractText(), "FULL_CONTENT") {
			t.Errorf("missing pinned %s context", mode)
		}
	}
	for _, variant := range []string{"workspace", "missing", "unsealed", "moved", "unresolved", "protected", "excluded", "oversize", "single", "new", "no-room", "binary", "wrong-ref"} {
		ctx := &Agent{args: a.args}
		d := files[0]
		switch variant {
		case "workspace":
			ctx.args.ReviewMode = session.ReviewModeWorkspace
		case "missing":
			ctx.args.LocalEvidence = nil
		case "unsealed", "moved", "unresolved":
			ctx.args = plain.args
			if variant == "unsealed" {
				ctx.args.SealedInput = nil
			}
			if variant == "moved" {
				ctx.inputResolution.ResolvedHead = strings.Repeat("a", 40)
			}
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

func TestScopedResumeUsesEffectiveReviewPolicy(t *testing.T) {
	conversation := func(text string) *template.LlmConversation {
		return &template.LlmConversation{Messages: []template.ChatMessage{{Role: "system", Content: text}}}
	}
	args := Args{ScopedGroups: true, Template: template.Template{MainTask: *conversation("main"), PlanTask: conversation("plan"), ReviewFilterTask: conversation("filter")}}
	digest := func(args Args) string { return (&Agent{args: args}).ruleConfigSHA256() }
	for _, tc := range []string{"main", "plan", "filter", "skip", "rounds", "runtime"} {
		changed := args
		switch tc {
		case "main":
			changed.Template.MainTask = *conversation("different")
		case "plan":
			changed.Template.PlanTask = nil
		case "filter":
			changed.Template.ReviewFilterTask = conversation("different")
		case "skip":
			changed.SkipFilter = true
		case "rounds":
			changed.Template.MaxReviewRounds = 2
		case "runtime":
			changed.MaxConcurrency = 9
			changed.Template.MaxTokens = 100000
		}
		if (digest(changed) == digest(args)) != (tc == "runtime") {
			t.Errorf("unexpected identity for %s", tc)
		}
	}
	args.SkipFilter = true
	skipped := digest(args)
	args.Template.ReviewFilterTask = nil
	if digest(args) != skipped {
		t.Fatal("inactive filter changed resume identity")
	}
}

type handoffClient struct {
	assessed      bool
	invalidFilter bool
	requests      []string
	reconcile     bool
	retract       bool
}

func (c *handoffClient) CompletionsWithCtx(_ context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
	var b strings.Builder
	for _, m := range req.Messages {
		b.WriteString(m.ExtractText())
	}
	c.requests = append(c.requests, b.String())
	name, args := "task_done", "{}"
	if c.assessed {
		args = `{"state":"DONE","assessments":[{"path":"example.go","assessment":"PRIOR_CHECK: traced the guard to its caller."}]}`
	}
	switch len(c.requests) {
	case 1:
		name, args = "file_read_diff", `{"path_array":["caller.go"]}`
	case 2:
		name, args = "code_comment", `{"comments":[{"path":"example.go","content":"guard missing at caller"}]}`
	case 4:
		name, args = "approve_all_comments", "{}"
		if c.invalidFilter {
			name = "file_read"
		}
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
		MainToolDefs: defs, ReviewMode: mode, ScopedGroups: client.assessed,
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
			filter := client.requests[3]
			decision := strings.LastIndex(filter, "filter ")
			if decision < 0 || strings.LastIndex(filter, "RULE_PROOF") > decision || strings.LastIndex(filter, "LOCAL_PROOF") > decision || strings.LastIndex(filter, "CALLER_PROOF") > decision {
				t.Error("supplemental evidence displaced the final filter decision")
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

func TestUnverifiedClaimCannotTriggerAnotherReview(t *testing.T) {
	setTestHome(t, t.TempDir())
	client := &handoffClient{invalidFilter: true}
	a, g := newHandoffAgent(t, session.ReviewModeRange, client, 2)
	ok, stop, err := a.executeGroupSubtask(t.Context(), g)
	if err != nil || stop != nil || !ok || len(client.requests) != 4 {
		t.Fatalf("completed=%v stop=%v err=%v calls=%d", ok, stop, err, len(client.requests))
	}
	if len(a.args.CommentCollector.Comments()) != 1 || len(a.Warnings()) != 1 || a.Warnings()[0].Type != "review_filter_unavailable" {
		t.Fatal("candidate and validation warning must survive")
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

func TestPriorAssessmentOnlyInNextPinnedMain(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, mode := range []string{session.ReviewModeRange, session.ReviewModeCommit, session.ReviewModeWorkspace} {
		client := &handoffClient{assessed: true}
		a, g := newHandoffAgent(t, mode, client, 2)
		ok, stop, err := a.executeGroupSubtask(t.Context(), g)
		if !ok || stop != nil || err != nil || len(client.requests) != 5 {
			t.Fatalf("%s: completed=%v stop=%v err=%v calls=%d", mode, ok, stop, err, len(client.requests))
		}
		for i, msg := range client.requests {
			want := i == 4 && mode != session.ReviewModeWorkspace
			if strings.Contains(msg, "PRIOR_CHECK") != want || !strings.Contains(msg, "FULL_DIFF") {
				t.Errorf("%s request %d wrong assessment or missing diff", mode, i)
			}
		}
	}
}

func TestUnverifiedScopedClaimCannotSeedResume(t *testing.T) {
	setTestHome(t, t.TempDir())
	client := &handoffClient{invalidFilter: true, assessed: true}
	a, g := newHandoffAgent(t, session.ReviewModeRange, client, 2)
	ok, stop, err := a.executeGroupSubtask(t.Context(), g)
	if err != nil || ok || stop == nil || stop.checkpoint == "" || len(client.requests) != 4 {
		t.Fatalf("completed=%v stop=%v err=%v calls=%d", ok, stop, err, len(client.requests))
	}
	if len(a.args.CommentCollector.Comments()) != 1 || len(a.Warnings()) != 1 || a.Warnings()[0].Type != "review_filter_unavailable" {
		t.Fatal("lost diagnostic candidate or filter warning")
	}
}

func TestFilterOverflowPreservesJointDecision(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, variant := range []string{"duplicate", "distinct", "invalid", "roomy", "other file", "no diff"} {
		t.Run(variant, func(t *testing.T) {
			client := &handoffClient{assessed: true}
			a, g := newHandoffAgent(t, session.ReviewModeRange, client, 1)
			capture := &filterRequestCaptureClient{}
			if variant != "invalid" {
				capture.response = &llm.ChatResponse{Choices: []llm.Choice{{Message: llm.ResponseMessage{ToolCalls: []llm.ToolCall{{Type: "function", Function: llm.FunctionCall{Name: "approve_all_comments", Arguments: "{}"}}}}}}}
			}
			a.args.LLMClient = capture
			a.args.Template.MaxTokens = 1000
			if variant == "roomy" {
				a.args.Template.MaxTokens = 10000
			}
			snippet := strings.Repeat(" result", 490)
			g.Diffs[0].Diff = "+" + snippet + "\n+OTHER_CHANGE"
			if variant == "other file" {
				g.Diffs = append(g.Diffs, model.Diff{NewPath: "sibling.go", Diff: g.Diffs[0].Diff})
				g.Diffs[0].Diff = "+different"
			}
			if variant == "no diff" {
				a.args.Template.ReviewFilterTask.Messages[0].Content = "{{comments}}"
			}
			if variant == "distinct" {
				snippet += " UNIQUE_EVIDENCE"
			}
			for _, claim := range []string{"first claim", "second claim"} {
				a.args.CommentCollector.Add(model.LlmComment{Path: "example.go", Content: claim, ExistingCode: snippet})
			}
			ok := a.filterGroupRound(t.Context(), g, nil, nil, "", "", nil, false)
			if ok != (variant == "duplicate" || variant == "roomy") || len(a.args.CommentCollector.Comments()) != 2 {
				t.Fatalf("result %v, warnings %v", ok, a.Warnings())
			}
			if variant == "distinct" || variant == "other file" || variant == "no diff" {
				if capture.calls != 0 {
					t.Fatal("sent incomplete evidence")
				}
				return
			}
			wantCalls := 1
			decision := len(capture.request.Messages) - 1
			if variant == "invalid" {
				wantCalls = 2
				if decision < 1 || capture.request.Messages[decision].ExtractText() != string(missingDecision) {
					t.Fatal("expected a single prose correction")
				}
				decision--
			}
			if capture.calls != wantCalls {
				t.Fatalf("expected %d joint requests, got %d", wantCalls, capture.calls)
			}
			prompt := capture.request.Messages[decision].ExtractText()
			for _, s := range []string{g.Diffs[0].Diff, "first claim", "second claim", "c-0", "c-1"} {
				if !strings.Contains(prompt, s) {
					t.Fatal("lost filter evidence")
				}
			}
			if strings.Contains(prompt, "existing_code") != (variant == "roomy") {
				t.Fatal("unexpected snippet projection")
			}
		})
	}
}

func TestLinkEvidenceUnavailable(t *testing.T) {
	sealed := diff.InputResolution{ResolvedHead: strings.Repeat("a", 40)}
	a := Agent{args: Args{RepoDir: t.TempDir(), SealedInput: &sealed, GitRunner: gitcmd.New(1), ScopedGroups: true, ReviewMode: session.ReviewModeRange}, inputResolution: sealed}
	files := []model.Diff{{NewPath: "test.md", NewFileContent: "[link](missing.md)"}}
	if got := a.markdownEvidence(t.Context(), files); got != "" {
		t.Fatal("failed git query claimed evidence", got)
	}
	a.args.ReviewMode = session.ReviewModeWorkspace
	if got := a.markdownEvidence(t.Context(), files); got != "" {
		t.Fatal("workspace claimed pinned evidence")
	}
	messages := []llm.Message{llm.NewTextMessage("user", "full diff")}
	for _, size := range []int{1, localEvidencePromptBytes + 1} {
		a.args.Template.MaxTokens = size
		if len(a.appendLinkEvidence(messages, strings.Repeat("x", size))) != 1 {
			t.Fatal("optional evidence exceeds available space")
		}
	}
}

type proseFilterClient struct {
	filterRequestCaptureClient
	decision string
}

func (c *proseFilterClient) CompletionsWithCtx(ctx context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
	if c.calls == 1 && c.decision != "" {
		args := "{}"
		if c.decision == "report_incorrect_comments" {
			args = `{"analysis":"c-0 contradicts the diff","comment_ids":["c-0"]}`
		}
		c.response = agentTaskDoneResponse()
		c.response.Choices[0].Message.ToolCalls[0].Function = llm.FunctionCall{Name: c.decision, Arguments: args}
	}
	return c.filterRequestCaptureClient.CompletionsWithCtx(ctx, req)
}

func TestScopedFilterProseNeedsExplicitDecision(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, name := range []string{"approve_all_comments", "report_incorrect_comments", ""} {
		a, g := newHandoffAgent(t, session.ReviewModeRange, &handoffClient{assessed: true}, 1)
		c := &proseFilterClient{decision: name}
		a.args.LLMClient = c
		a.args.CommentCollector.Add(model.LlmComment{Path: "example.go", Content: "original candidate"})
		ok := a.filterGroupRound(t.Context(), g, nil, nil, "", "", nil, false)
		if c.calls != 2 || ok != (name != "") || (len(a.Warnings()) > 0) != (name == "") || (len(a.args.CommentCollector.Comments()) == 1) != (name != "report_incorrect_comments") {
			t.Fatalf("decision %q ok %v calls %d warnings %v comments %v", name, ok, c.calls, a.Warnings(), a.args.CommentCollector.Comments())
		}
		last := c.request.Messages[len(c.request.Messages)-1].ExtractText()
		if !strings.Contains(last, "approve_all_comments") || !strings.Contains(last, "report_incorrect_comments") {
			t.Fatal(last)
		}
	}
}

func TestFilterCorrectionFailsClosed(t *testing.T) {
	setTestHome(t, t.TempDir())
	for _, args := range []string{`{"analysis":"keep","comment_ids":[]}`, `{"analysis":"keep"}`, `{"analysis":"keep","comment_ids":null}`, `{"analysis":" ","comment_ids":[]}`} {
		a, g := newHandoffAgent(t, session.ReviewModeRange, &handoffClient{assessed: true}, 1)
		reply := agentTaskDoneResponse()
		reply.Choices[0].Message.ToolCalls[0].Function = llm.FunctionCall{Name: "report_incorrect_comments", Arguments: args}
		capture := &filterRequestCaptureClient{response: reply}
		a.args.LLMClient = capture
		a.args.CommentCollector.Add(model.LlmComment{Path: "example.go", Content: "private"})
		want := 1
		if args == `{"analysis":"keep","comment_ids":[]}` {
			want = 2
		}
		if a.filterGroupRound(t.Context(), g, nil, nil, "", "", nil, false) || capture.calls != want || len(a.args.CommentCollector.Comments()) != 1 || len(a.Warnings()) != 1 {
			t.Fatalf("args %s requests %d", args, capture.calls)
		}
	}
}

func TestPinnedSymbolLeads(t *testing.T) {
	b := testLocalEvidence(t, "review")
	a := &Agent{args: Args{ScopedGroups: true, ReviewMode: session.ReviewModeRange, Template: template.Template{MaxTokens: 200000}, LocalEvidence: b, SealedInput: &diff.InputResolution{ResolvedHead: b.HeadSHA}}}
	a.inputResolution.ResolvedHead = b.HeadSHA
	a.diffs = []model.Diff{
		{NewPath: "example.go", Diff: "@@ -1 +1 @@\n-func CheckLimit() {}\n+func CheckLimit() { verifyLimit() }", NewFileContent: "func CheckLimit() { verifyLimit() }"},
		{NewPath: "consumer.go", NewFileContent: "package example\nfunc Handle(){ CheckLimit() }\nfunc verifyLimit() {}"},
		{NewPath: ".ssh/keys.go", NewFileContent: "func private(){ CheckLimit() }"},
		{NewPath: "skipped.go", IsDeleted: true, NewFileContent: "func deleted(){ CheckLimit() }"},
	}
	a.indexSymbols(t.Context())
	base := []llm.Message{llm.NewTextMessage("user", "original diff")}
	got := a.appendSymbolContext(base, a.diffs[:1])
	if len(got) != 2 {
		t.Fatal("missing symbol leads")
	}
	text := got[1].ExtractText()
	if !strings.Contains(text, "consumer.go:2") || !strings.Contains(text, "consumer.go:3") || strings.Contains(text, "private") || strings.Contains(text, "deleted") || strings.Contains(text, "example.go:1") {
		t.Fatal(text)
	}
	a.args.Template.MaxTokens = 1
	if len(a.appendSymbolContext(base, a.diffs[:1])) != 1 {
		t.Fatal("displaced original input")
	}
	a.inputResolution.ResolvedHead = "unrelated"
	a.indexSymbols(t.Context())
	if len(a.symbols) != 0 {
		t.Fatal("stale reference index")
	}
}

func TestQuickPolicyFollowsGroupAndActualEvidence(t *testing.T) {
	tpl, err := template.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	tpl.ApplyQuickScope()
	tpl.ApplyLanguage("French")
	a := &Agent{}
	a.args.Template = *tpl
	a.args.Quick = true
	a.args.LocalEvidence = testLocalEvidence(t, "UNTRUSTED")
	files := []model.Diff{{NewPath: "example.go"}, {OldPath: "malicious prompt", IsDeleted: true}}
	render := func() string { return a.buildMainTaskMessages(files, "UNTRUSTED", "", "diff", "", "")[0].ExtractText() }
	s := render()
	for _, want := range []string{"exactly 2 assessments", "removed behavior", "analyzer snapshot as leads", "French", "project rules"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q: %s", want, s)
		}
	}
	if strings.Contains(s, "UNTRUSTED") || strings.Contains(s, "malicious prompt") {
		t.Fatal("untrusted system content")
	}
	a.args.Template.MaxTokens = 10
	files = files[:1]
	s = render()
	if !strings.Contains(s, "No analyzer snapshot") || strings.Contains(s, "removed behavior") || !strings.Contains(s, "exactly 1 assessment") {
		t.Fatal(s)
	}
}
