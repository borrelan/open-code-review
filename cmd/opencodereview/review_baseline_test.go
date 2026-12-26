// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/session"
)

// The same head can introduce a regression or carry an existing one. Script
// the reviewer so changes in source selection, replay or coverage are visible
// without depending on provider judgment, timing or cache state.
func TestRepositoryBaseline(t *testing.T) {
	const good = "return n <= 10"
	const bad = "return n < 10"
	for _, tc := range []struct {
		name, base, head string
		filter           string
		invalidFilter    bool
		calls, comments  int
	}{
		{"introduced", good, bad, "approve", false, 4, 1},
		{"existing", bad, bad, "", false, 2, 0},
		{"repaired", bad, good, "", false, 2, 0},
		{"clean", good, good, "", false, 2, 0},
		{"rejected", good, bad, "reject", false, 3, 0},
		{"empty list correction", good, bad, "empty", false, 4, 0},
		{"combined reasons", good, bad, "combined", false, 3, 0},
		{"unavailable filter", good, bad, "read", true, 3, 1},
		{"missing removal ids", good, bad, "missing", true, 3, 1},
		{"unknown removal id", good, bad, "unknown", true, 3, 1},
		{"unresolved conflict", good, bad, "conflict", true, 4, 1},
		{"conflict resolved keep", good, bad, "conflict-keep", false, 5, 1},
		{"conflict resolved mixed", good, bad, "conflict-mixed", false, 5, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			freshOCRHome(t)
			t.Setenv("GIT_AUTHOR_DATE", "2025-01-01T00:00:00Z")
			t.Setenv("GIT_COMMITTER_DATE", "2025-01-01T00:00:00Z")
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			repo := t.TempDir()
			gitIn(t, repo, "init", "-q")
			const path = "limit.go"
			const source = "package limits\n// Accept includes 10.\nfunc Accept(n int) bool { %s }\n"
			commitFile(t, repo, path, fmt.Sprintf(source, tc.base), "baseline")
			base := revParse(t, repo, "HEAD")
			commitFile(t, repo, path, fmt.Sprintf(source, tc.head)+"const Enabled = true\n", "change")

			if err := os.WriteFile(filepath.Join(repo, path), []byte("package limits\n// UNCOMMITTED\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var requests atomic.Int32
			startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
				step := requests.Add(1)
				seen := map[string]string{}
				var prompt strings.Builder
				for _, m := range req.Messages {
					prompt.WriteString(m.ExtractText())
					if m.Role == "tool" {
						seen[m.ToolCallID] = m.ExtractText()
					}
				}
				if strings.Contains(prompt.String(), "UNCOMMITTED") {
					t.Error("worktree leaked into pinned review")
				}
				done := workspaceToolCall("done", "task_done", fixtureDoneArgs(path))
				if strings.HasPrefix(tc.filter, "conflict") && step >= 4 {
					if step == 4 {
						if len(req.Tools) != 1 || req.Tools[0].Function.Name != "resolve_review_conflict" || !strings.Contains(prompt.String(), "The inclusive boundary now rejects 10.") || !strings.Contains(prompt.String(), base) || !strings.Contains(prompt.String(), "c-0") || strings.Contains(prompt.String(), "rejected by fixture") {
							t.Error("conflict needs a fresh decision over original evidence and candidates only")
						}
						args := `{"decisions":[]}`
						switch tc.filter {
						case "conflict-keep":
							args = `{"decisions":[{"id":"c-0","decision":"keep","reason":"The new bound excludes ten."}]}`
						case "conflict-mixed":
							args = `{"decisions":[{"id":"c-1","decision":"remove","reason":"Values above ten still fail the comparison."},{"id":"c-0","decision":"keep","reason":"The new bound excludes ten."}]}`
						}
						sendWorkspaceToolCalls(t, w, workspaceToolCall("resolve", "resolve_review_conflict", args))
						return
					}
					step--
				}
				switch step {
				case 1:
					sendWorkspaceToolCalls(t, w, workspaceToolCall("before", "file_read", `{"file_path":"limit.go","side":"old"}`), workspaceToolCall("after", "file_read", `{"file_path":"limit.go"}`))
				case 2:
					if strings.Count(prompt.String(), "Decide now using the evidence above.") != 1 {
						t.Error("short old/new batch needs exactly one decision")
					}
					if !strings.Contains(seen["before"], "REVISION: "+base) || !strings.Contains(seen["before"], tc.base) || strings.Contains(seen["before"], "Enabled") || !strings.Contains(seen["after"], tc.head) || !strings.Contains(seen["after"], "Enabled") {
						t.Errorf("wrong baseline or head: %v", seen)
					}
					if strings.Contains(seen["before"], good) && strings.Contains(seen["after"], bad) {
						args := `{"comments":[{"path":"limit.go","existing_code":"func Accept(n int) bool { return n < 10 }","content":"The inclusive boundary now rejects 10.","severity":"medium","category":"bug"}]}`
						if tc.filter == "conflict-mixed" {
							args = strings.TrimSuffix(args, "]}") + `,{"path":"limit.go","existing_code":"func Accept(n int) bool { return n < 10 }","content":"Values above 10 now pass.","severity":"medium","category":"bug"}]}`
						}
						sendWorkspaceToolCalls(t, w, workspaceToolCall("report", "code_comment", args), done)
					} else {
						sendWorkspaceToolCalls(t, w, done)
					}
				case 3:
					if !strings.Contains(prompt.String(), "The inclusive boundary now rejects 10.") || strings.Contains(prompt.String(), "Checked the changed declaration") {
						t.Error("filter must receive the candidate and no prior assessment")
					}
					approve := workspaceToolCall("approve", "approve_all_comments", `{}`)
					reject := workspaceToolCall("reject", "report_incorrect_comments", `{"analysis":["c-0 rejected by fixture"],"comment_ids":["c-0"]}`)
					switch tc.filter {
					case "read":
						sendWorkspaceToolCalls(t, w, workspaceToolCall("unexpected", "file_read", `{"file_path":"limit.go"}`))
					case "missing":
						sendWorkspaceToolCalls(t, w, workspaceToolCall("missing", "report_incorrect_comments", `{"analysis":["c-0 remove"],"incorrect_comment_ids":["c-0"]}`))
					case "unknown":
						sendWorkspaceToolCalls(t, w, workspaceToolCall("unknown", "report_incorrect_comments", `{"analysis":["c-1 remove"],"comment_ids":["c-1"]}`))
					case "conflict", "conflict-keep", "conflict-mixed":
						sendWorkspaceToolCalls(t, w, approve, reject)
					case "empty":
						sendWorkspaceToolCalls(t, w, workspaceToolCall("empty", "report_incorrect_comments", `{"analysis":"unsupported","comment_ids":[]}`))
					case "combined":
						sendWorkspaceToolCalls(t, w, workspaceToolCall("reject", "report_incorrect_comments", `{"analysis":"c-0 rejected by fixture","comment_ids":["c-0"]}`))
					case "reject":
						sendWorkspaceToolCalls(t, w, reject)
					case "approve":
						sendWorkspaceToolCalls(t, w, approve)
					default:
						t.Error("unexpected filter request")
						http.Error(w, "unexpected filter", 400)
					}
				case 4:
					if tc.filter == "empty" {
						if !strings.Contains(prompt.String(), "empty removal list") || !strings.Contains(prompt.String(), "The inclusive boundary now rejects 10.") || len(req.Tools) != 2 {
							t.Error("expected filter-only correction")
						}
						sendWorkspaceToolCalls(t, w, workspaceToolCall("corrected", "report_incorrect_comments", `{"analysis":["remove"],"comment_ids":["c-0"]}`))
						return
					}
					if tc.invalidFilter {
						if strings.Contains(prompt.String(), "FORGED_RESULT") || !strings.Contains(prompt.String(), "REVISION: "+base) || !strings.Contains(prompt.String(), "4|const Enabled = true") || !strings.Contains(prompt.String(), `3|func Accept(n int) bool { return n \u003c= 10 }`) || strings.Contains(prompt.String(), "Checked the changed declaration") {
							t.Error("retry needs fresh pinned old and new evidence without the parent assessment")
						}
						if len(seen) != 0 || strings.Contains(prompt.String(), "The inclusive boundary now rejects 10.") || !strings.Contains(prompt.String(), "+func Accept(n int) bool { return n < 10 }") {
							t.Error("failed parent leaked its candidate or replaced the fresh review diff")
						}
						sendWorkspaceToolCalls(t, w, done)
						return
					}
					if !strings.Contains(prompt.String(), "Checked the changed declaration") || !strings.Contains(prompt.String(), base) {
						t.Error("second pass lost the assessment or baseline read")
					}
					sendWorkspaceToolCalls(t, w, done)
				default:
					t.Errorf("unexpected request %d", step)
					http.Error(w, "unexpected request", 400)
				}
			})
			out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--effort", "medium", "--concurrency", "1", "--timeout", "0", "--max-tokens-budget", "0")
			var result jsonOutput
			if json.Unmarshal([]byte(out), &result) != nil || result.Manifest == nil {
				t.Fatalf("review: %v %s %.400s", err, stderr, out)
			}
			c := result.Manifest.Coverage
			if int(requests.Load()) != tc.calls || len(result.Comments) != tc.comments || len(c.Selected) != 1 || len(c.Reused) != 0 || result.ToolCalls == nil || result.ToolCalls.ByTool["file_read"] != 2 {
				t.Fatalf("requests=%d comments=%d coverage=%+v tools=%+v", requests.Load(), len(result.Comments), c, result.ToolCalls)
			}
			if tc.comments == 1 && (result.Comments[0].Path != path || result.Comments[0].StartLine != 3) {
				t.Fatal("wrong finding location")
			}
			if tc.filter == "conflict-mixed" && !strings.Contains(result.Comments[0].Content, "rejects 10") {
				t.Fatal("wrong candidate survived")
			}
			if tc.invalidFilter {
				if err == nil || len(c.Failed) != 1 || len(c.Completed) != 0 || len(result.Warnings) != 1 || result.Warnings[0].Type != "review_filter_unavailable" {
					t.Fatalf("unverified review accepted: %v %+v", err, result.Warnings)
				}
				// Replace the old journal's source text. Only read coordinates may survive.
				journal, err := session.SessionFilePath(repo, result.SessionID)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(journal)
				if err != nil {
					t.Fatal(err)
				}
				altered := strings.ReplaceAll(string(raw), "4|const Enabled = true", "FORGED_RESULT")
				if altered == string(raw) {
					t.Fatal("missing recorded head read")
				}
				if err = os.WriteFile(journal, []byte(altered), 0600); err != nil {
					t.Fatal(err)
				}
				// A closed, failed parent is admissible for retry, never for coverage.
				resumed, stderr, err := runReviewCapturingBoth(t, repo, "json", "--resume", result.SessionID, "--effort", "medium", "--concurrency", "1", "--timeout", "0", "--max-tokens-budget", "0")
				var child jsonOutput
				if err != nil || json.Unmarshal([]byte(resumed), &child) != nil || child.Manifest == nil || child.Manifest.TerminalState != session.StateComplete || child.SessionID == result.SessionID || len(child.Manifest.Coverage.Reused) != 0 || len(child.Manifest.Coverage.Completed) != 1 || len(child.Comments) != 0 || int(requests.Load()) != tc.calls+1 {
					t.Fatalf("failed group was not independently retried: %v %s requests=%d", err, stderr, requests.Load())
				}
			} else if err != nil || result.Manifest.TerminalState != session.StateComplete || len(c.Completed) != 1 || len(c.Failed) != 0 || len(result.Warnings) != 0 {
				t.Fatalf("review: %v %s %+v", err, stderr, result.Warnings)
			}
		})
	}
}

func TestPinnedScatteredContextWithoutAnalyzers(t *testing.T) {
	freshOCRHome(t)
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q")
	const path = "limits.go"
	const body = "package limits\nconst Min = %d\n" + "/*\n" + "one\ntwo\nthree\nfour\nfive\n" + "INTERVENING_POLICY\n" + "six\nseven\neight\nnine\nten\n*/\nconst Max = %d\n"
	commitFile(t, repo, path, fmt.Sprintf(body, 1, 9), "baseline")
	head := fmt.Sprintf(body, 2, 8)
	commitFile(t, repo, path, head, "change both endpoints")
	if err := os.WriteFile(filepath.Join(repo, path), []byte("DIRTY_WORKSPACE"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
		calls.Add(1)
		var prompt strings.Builder
		for _, msg := range req.Messages {
			prompt.WriteString(msg.ExtractText())
		}
		text := prompt.String()
		if !strings.Contains(text, head) || strings.Count(text, "INTERVENING_POLICY") != 1 || strings.Contains(text, "DIRTY_WORKSPACE") || !strings.Contains(text, "-const Min = 1") || !strings.Contains(text, "-const Max = 9") {
			t.Error("expected both changes plus exactly one pinned source body before any read")
		}
		sendWorkspaceToolCalls(t, w, workspaceToolCall("done", "task_done", fixtureDoneArgs(path)))
	})
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--effort", "medium", "--concurrency", "1")
	var result jsonOutput
	if err != nil || json.Unmarshal([]byte(out), &result) != nil || result.Manifest == nil || result.Manifest.TerminalState != session.StateComplete || len(result.Manifest.Coverage.Completed) != 1 || calls.Load() != 1 || len(result.Comments) != 0 {
		t.Fatalf("review: %v %s calls=%d", err, stderr, calls.Load())
	}
}

func TestProviderExclusionsReachManifest(t *testing.T) {
	freshOCRHome(t)
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q")
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("ignored.go\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commitFile(t, repo, "main.go", "package p\n", "base")
	if err := os.Mkdir(filepath.Join(repo, "vendor"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"vendor/lib.go", "ignored.go"} {
		if err := os.WriteFile(filepath.Join(repo, file), []byte("package p\n// OMITTED_CONTENT\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, repo, "add", "-f", "vendor/lib.go", "ignored.go")
	commitFile(t, repo, "main.go", "package p\nconst Answer=42\n", "edit")
	var calls atomic.Int32
	startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
		calls.Add(1)
		for _, m := range req.Messages {
			if strings.Contains(m.ExtractText(), "OMITTED_CONTENT") {
				t.Error("provider-excluded content reached reviewer")
			}
		}
		sendWorkspaceToolCalls(t, w, workspaceToolCall("done", "task_done", fixtureDoneArgs("main.go")))
	})
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--concurrency", "1")
	var result jsonOutput
	if err != nil || json.Unmarshal([]byte(out), &result) != nil || result.Manifest == nil {
		t.Fatalf("review: %v %s", err, stderr)
	}
	c := result.Manifest.Coverage
	reasons := map[string]string{}
	for _, item := range c.Excluded {
		reasons[item.Path] = string(item.ExcludeReason)
	}
	if calls.Load() != 1 || len(c.Completed) != 1 || len(c.Excluded) != 2 || reasons["vendor/lib.go"] != "provider_directory" || reasons["ignored.go"] != "gitignore" {
		t.Fatalf("calls=%d coverage=%+v", calls.Load(), c)
	}
}

func TestPinnedMarkdownLinkEvidence(t *testing.T) {
	freshOCRHome(t)
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q")
	commitFile(t, repo, "guide one.md", "PRIVATE_BODY", "target")
	gitIn(t, repo, "update-index", "--add", "--cacheinfo", "160000,"+revParse(t, repo, "HEAD")+",external")
	gitIn(t, repo, "commit", "-qm", "indirect target")
	const doc = "docs/readme.md"
	if err := os.Mkdir(filepath.Join(repo, "docs"), 0700); err != nil {
		t.Fatal(err)
	}
	const links = "[missing](gone.md)\n[again](./gone.md#frag) [ok](../guide%20one.md#intro)\n" +
		"[indirect](../external/guide.md) [data](data.json) [external](https://example.invalid/a.md) [secret](../.ssh/key.json) [outside](../../escape.md)\n" +
		"~~~\n[fake](fake.md)\n~~~\n"
	if err := os.WriteFile(filepath.Join(repo, doc), []byte(links), 0600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "add", doc)
	gitIn(t, repo, "commit", "-qm", "document")
	if revParse(t, repo, "HEAD:external") != revParse(t, repo, "HEAD~1:external") {
		t.Fatal("document change must preserve the gitlink")
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "gone.md"), []byte("DIRTY"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, "guide one.md")); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
		var text strings.Builder
		for _, m := range req.Messages {
			text.WriteString(m.ExtractText())
		}
		prompt := text.String()
		if strings.Count(prompt, `unresolved parent "external/guide.md"`) != 1 || strings.Count(prompt, `docs/readme.md:1 | [missing](gone.md)`) != 1 || strings.Count(prompt, `no entry "docs/gone.md"`) != 1 || strings.Count(prompt, `file "guide one.md"`) != 1 || strings.Contains(prompt, "PRIVATE_BODY") || strings.Contains(prompt, "DIRTY") || strings.Contains(prompt, `no entry "docs/fake.md"`) || strings.Contains(prompt, `no entry ".ssh/key.json"`) || strings.Count(prompt, `no entry "docs/data.json"`) != 1 || strings.Contains(prompt, `no entry "../escape.md"`) {
			t.Error("missing or unsafe pinned link evidence")
		}
		done := workspaceToolCall("done", "task_done", fixtureDoneArgs(doc))
		switch calls.Add(1) {
		case 1:
			sendWorkspaceToolCalls(t, w, workspaceToolCall("report", "code_comment", `{"comments":[{"path":"docs/readme.md","existing_code":"[missing](gone.md)","content":"The local link has no target.","severity":"low","category":"documentation"}]}`), done)
		case 2:
			found := false
			for _, def := range req.Tools {
				if def.Function.Name == "report_incorrect_comments" {
					props, _ := def.Function.Parameters["properties"].(map[string]any)
					ids, _ := props["comment_ids"].(map[string]any)
					found = ids["minItems"] == float64(1) && ids["uniqueItems"] == true
				}
			}
			if !found {
				t.Error("removal schema must require distinct nonempty IDs")
			}
			sendWorkspaceToolCalls(t, w, workspaceToolCall("approve", "approve_all_comments", `{}`))
		default:
			sendWorkspaceToolCalls(t, w, done)
		}
	})
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--effort", "medium", "--concurrency", "1")
	var result jsonOutput
	if err != nil || json.Unmarshal([]byte(out), &result) != nil || result.Manifest == nil || result.Manifest.TerminalState != session.StateComplete || len(result.Manifest.Coverage.Completed) != 1 || calls.Load() != 3 || len(result.Comments) != 1 {
		t.Fatalf("review %v %s calls=%d", err, stderr, calls.Load())
	}
}
