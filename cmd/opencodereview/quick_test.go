// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alibaba/open-code-review/internal/llm"
)

func TestQuickReviewQuestionsAreNotFindings(t *testing.T) {
	repo, _ := initRepoWithCommit(t, "base")
	commitFile(t, repo, "api.go", "package api\nfunc Read(){ external() }\n", "change")
	freshOCRHome(t)
	var calls atomic.Int32
	startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
		if calls.Add(1) > 1 {
			t.Error("unrequested follow-up")
		}
		system := req.Messages[0].ExtractText()
		if !strings.Contains(system, "exactly 1 assessment") || strings.Contains(system, "code_search") || strings.Contains(system, "evidence_read") || !strings.Contains(system, "No analyzer snapshot") || !strings.Contains(system, "512") || !strings.Contains(system, "Always respond in") {
			t.Errorf("wrong quick policy: %s", system)
		}
		for _, d := range req.Tools {
			if d.Function.Name == "task_done" {
				b, _ := json.Marshal(d.Function.Parameters)
				for _, part := range []string{`"enum":["api.go"]`, `"minItems":1`, `"maxItems":1`} {
					if !strings.Contains(string(b), part) {
						t.Errorf("missing %s from %s", part, b)
					}
				}
			}
		}
		if len(req.Tools) != 2 {
			t.Errorf("unexpected tools %d", len(req.Tools))
		}
		for _, d := range req.Tools {
			if d.Function.Name != "code_comment" && d.Function.Name != "task_done" {
				t.Error(d.Function.Name)
			}
		}
		var text string
		for _, m := range req.Messages {
			text += m.ExtractText()
		}
		if !strings.Contains(text, "Quick review") || !strings.Contains(text, "external()") || strings.Contains(text, "Complete selected files at the reviewed head") {
			t.Error("unexpected review scope")
		}
		sendWorkspaceToolCalls(t, w, workspaceToolCall("done", "task_done", `{"state":"DONE","assessments":[{"path":"api.go","assessment":"Checked the new call."},{"path":"api.go","question":"Can external block under the caller lock?"}]}`))
	})
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--quick")
	if err != nil || calls.Load() != 1 || !strings.Contains(out, "investigation_needed") || !strings.Contains(out, "Can external block") || !strings.Contains(out, "quick_review") {
		t.Fatalf("quick review %v %d %.500s %.500s", err, calls.Load(), out, stderr)
	}
}

func TestQuickReviewRejectsMixedScope(t *testing.T) {
	for _, o := range []reviewOptions{{}, {analysis: true, commit: "HEAD"}, {plan: true, commit: "HEAD"}, {effort: "medium", commit: "HEAD"}, {noFilter: true, commit: "HEAD"}} {
		o.quick = true
		if err := validateReviewOptions(&o); err == nil || !strings.Contains(err.Error(), "--quick") {
			t.Fatal(o, err)
		}
	}
}

func TestQuickReviewRequiresDirectEvidenceForAbsence(t *testing.T) {
	repo, _ := initRepoWithCommit(t, "base")
	commitFile(t, repo, "input.go", "package input\nfunc Accept(n int) bool { return n <= 10 }\n", "base contract")
	commitFile(t, repo, "input.go", "package input\nfunc Accept(n int) bool { return n < 10 }\n", "change")
	freshOCRHome(t)
	var calls atomic.Int32
	startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
		var text string
		for _, m := range req.Messages {
			text += m.ExtractText()
		}
		if !strings.Contains(text, "Absence from a hunk") {
			t.Error("missing scope instruction")
		}
		switch calls.Add(1) {
		case 1:
			sendWorkspaceToolCalls(t, w, workspaceToolCall("report", "code_comment", `{"comments":[{"path":"input.go","existing_code":"func Accept(n int) bool { return n < 10 }","content":"The inclusive boundary now rejects 10.","severity":"medium","category":"bug"},{"path":"input.go","existing_code":"func Accept(n int) bool { return n < 10 }","content":"No caller validates inputs.","severity":"medium","category":"bug"},{"path":"input.go","existing_code":"not in supplied code","content":"Invented guard.","severity":"medium","category":"bug"}]}`), workspaceToolCall("done", "task_done", fixtureDoneArgs("input.go")))
		case 2:
			if strings.Contains(text, "Invented guard.") || !strings.Contains(text, "No caller validates inputs.") {
				t.Error("unexpected filter candidates")
			}
			sendWorkspaceToolCalls(t, w, workspaceToolCall("filter", "report_incorrect_comments", `{"analysis":["c-1 lacks evidence about the callers"],"comment_ids":["c-1"]}`))
		default:
			t.Error("unexpected extra round")
			sendWorkspaceToolCalls(t, w, workspaceToolCall("done", "task_done", fixtureDoneArgs("input.go")))
		}
	})
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--quick")
	if err != nil || calls.Load() != 2 || !strings.Contains(out, "inclusive boundary") || strings.Contains(out, "No caller validates inputs.") || !strings.Contains(out, "quick_anchor_unverified") || strings.Contains(out, "Invented guard.") {
		t.Fatalf("quick filter %v %d %.500s %.500s", err, calls.Load(), out, stderr)
	}
}
