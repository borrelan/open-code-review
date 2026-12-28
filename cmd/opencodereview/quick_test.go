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
			sendWorkspaceToolCalls(t, w, workspaceToolCall("filter", "verify_findings", `{"decisions":[{"id":"c-1","decision":"unresolved","reason":"Which callers enforce the boundary?"},{"id":"c-0","decision":"verified","reason":"The input 10 is no longer accepted","change":"+func Accept(n int) bool { return n < 10 }","witness":"return n <= 10"}]}`))
		default:
			t.Error("unexpected extra round")
			sendWorkspaceToolCalls(t, w, workspaceToolCall("done", "task_done", fixtureDoneArgs("input.go")))
		}
	})
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--quick")
	if err != nil || calls.Load() != 2 || !strings.Contains(out, "Which callers enforce") || !strings.Contains(out, "inclusive boundary") || strings.Contains(out, "No caller validates inputs.") || !strings.Contains(out, "quick_anchor_unverified") || strings.Contains(out, "Invented guard.") {
		t.Fatalf("quick filter %v %d %.500s %.500s", err, calls.Load(), out, stderr)
	}
}

func TestQuickVerificationUsesSealedCaller(t *testing.T) {
	repo, _ := initRepoWithCommit(t, "base")
	commitFile(t, repo, "caller.go", "package input\nfunc Use() bool { return Accept(10) }\n", "caller")
	commitFile(t, repo, "input.go", "package input\nfunc Accept(n int) bool { return n <= 10 }\n", "original")
	commitFile(t, repo, "input.go", "package input\nfunc Accept(n int) bool { return n < 10 }\n", "change")
	freshOCRHome(t)
	var calls atomic.Int32
	startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
		var text string
		for _, m := range req.Messages {
			text += m.ExtractText()
		}
		switch calls.Add(1) {
		case 1:
			sendWorkspaceToolCalls(t, w, workspaceToolCall("r", "code_comment", `{"comments":[{"path":"input.go","category":"bug","severity":"medium","existing_code":"func Accept(n int) bool { return n < 10 }","content":"Use now rejects its boundary input."}]}`), workspaceToolCall("d", "task_done", fixtureDoneArgs("input.go")))
		case 2:
			for _, d := range req.Tools {
				switch d.Function.Name {
				case "verify_findings", "file_read", "code_search", "ast_search":
				default:
					t.Error(d.Function.Name)
				}
			}
			if !strings.Contains(text, "return Accept(10)") || !strings.Contains(text, "one batch") || !strings.Contains(text, "counterevidence") || !strings.Contains(text, "reachable") {
				t.Error("missing verification policy")
			}
			sendWorkspaceToolCalls(t, w, workspaceToolCall("caller", "file_read", `{"file_path":"caller.go","start_line":1,"end_line":2}`), workspaceToolCall("old", "file_read", `{"file_path":"input.go","side":"old","start_line":2,"end_line":2}`), workspaceToolCall("secret", "file_read", `{"file_path":".env","start_line":1,"end_line":1}`))
		case 3:
			for _, msg := range req.Messages {
				if msg.Role == "assistant" || msg.Role == "tool" {
					t.Error("previous read requests leaked into decision")
				}
			}
			if !strings.Contains(req.Messages[0].ExtractText(), "Decision only") || strings.Contains(req.Messages[0].ExtractText(), "one batch") || len(req.Tools) != 1 || req.Tools[0].Function.Name != "verify_findings" || !strings.Contains(text, "return Accept(10)") || !strings.Contains(text, "SIDE: old") || !strings.Contains(text, "unavailable") {
				t.Errorf("wrong verifier evidence %.500s", text[max(0, len(text)-500):])
			}
			sendWorkspaceToolCalls(t, w, workspaceToolCall("verified", "verify_findings", `{"decisions":[{"id":"c-0","decision":"verified","reason":"Use passes exactly 10","change":"+func Accept(n int) bool { return n < 10 }","witness":"return Accept(10)"}]}`))
		default:
			t.Error("unexpected verifier round")
			http.Error(w, "unexpected", 400)
		}
	})
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--quick")
	if err != nil || calls.Load() != 3 || !strings.Contains(out, "Use now rejects") {
		t.Fatalf("verification %v %d %.500s %.500s", err, calls.Load(), out, stderr)
	}
}

func TestQuickVerificationUnavailableWithholdsProposals(t *testing.T) {
	repo, _ := initRepoWithCommit(t, "base")
	commitFile(t, repo, "scope.go", "package input\nfunc Apply(t *Template) { t.filter += scope }\n", "change")
	freshOCRHome(t)
	var calls atomic.Int32
	startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
		if calls.Add(1) == 1 {
			sendWorkspaceToolCalls(t, w, workspaceToolCall("r", "code_comment", `{"comments":[{"path":"scope.go","category":"maintainability","severity":"low","existing_code":"func Apply(t *Template) { t.filter += scope }","content":"Repeated initialization duplicates filter instructions."}]}`), workspaceToolCall("done", "task_done", fixtureDoneArgs("scope.go")))
			return
		}
		sendWorkspaceToolCalls(t, w, workspaceToolCall("bypass", "approve_all_comments", "{}"))
	})
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--quick")
	if calls.Load() != 3 || strings.Contains(out, "Repeated initialization") || !strings.Contains(out, "unverified candidates withheld") || !strings.Contains(out, `"status": "failed"`) {
		t.Fatalf("unsafe verifier failure %v %d %.700s %.300s", err, calls.Load(), out, stderr)
	}
}

func TestQuickVerificationRepairsIncompleteDecisionsAfterLookup(t *testing.T) {
	for _, retry := range []string{"valid", "partial"} {
		t.Run(retry, func(t *testing.T) {
			repo, _ := initRepoWithCommit(t, "base")
			commitFile(t, repo, "scope.go", "package scope\nfunc Apply(){ reset() }\n", "change")
			freshOCRHome(t)
			var calls atomic.Int32
			const partial = `{"decisions":[{"id":"c-0","decision":"unresolved","reason":"Incomplete batch"}]}`
			startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
				switch calls.Add(1) {
				case 1:
					sendWorkspaceToolCalls(t, w, workspaceToolCall("r", "code_comment", `{"comments":[{"path":"scope.go","existing_code":"func Apply(){ reset() }","content":"Lost state.","severity":"medium","category":"bug"},{"path":"scope.go","existing_code":"func Apply(){ reset() }","content":"Called twice.","severity":"medium","category":"bug"}]}`), workspaceToolCall("done", "task_done", fixtureDoneArgs("scope.go")))
				case 2:
					sendWorkspaceToolCalls(t, w, workspaceToolCall("read", "file_read", `{"file_path":"scope.go","start_line":1,"end_line":2}`))
				case 3:
					sendWorkspaceToolCalls(t, w, workspaceToolCall("short", "verify_findings", partial))
				case 4:
					if len(req.Tools) != 1 || req.Tools[0].Function.Name != "verify_findings" || !strings.Contains(req.Messages[len(req.Messages)-1].ExtractText(), "2 decisions") || !strings.Contains(req.Messages[len(req.Messages)-2].ExtractText(), "package scope") {
						t.Error("lost source evidence or correction contract")
					}
					batch := partial
					if retry == "valid" {
						batch = `{"decisions":[{"id":"c-0","decision":"unresolved","reason":"Missing owner.","question":"Who owns reset?"},{"id":"c-1","decision":"disproven","reason":"Single call."}]}`
					}
					sendWorkspaceToolCalls(t, w, workspaceToolCall("fix", "verify_findings", batch))
				default:
					t.Error("unbounded retry")
					http.Error(w, "unexpected", 400)
				}
			})
			out, _, err := runReviewCapturingBoth(t, repo, "json", "--quick")
			if calls.Load() != 4 || strings.Contains(out, "Missing owner.") || strings.Contains(out, "Incomplete batch") || strings.Contains(out, "Lost state.") || (retry == "valid" && (err != nil || !strings.Contains(out, "Who owns reset?"))) || (retry == "partial" && !strings.Contains(out, "unverified candidates withheld")) {
				t.Fatalf("%v calls=%d %.700s", err, calls.Load(), out)
			}
		})
	}
}
