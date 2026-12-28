// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/config/template"
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/tool"
)

type evidenceCapacitySpy struct {
	promptSpy
	requests  [][]llm.Message
	collector *tool.CommentCollector
}

func (s *evidenceCapacitySpy) CompletionsWithCtx(ctx context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
	s.mu.Lock()
	s.requests = append(s.requests, append([]llm.Message(nil), req.Messages...))
	first := len(s.requests) == 1
	s.mu.Unlock()
	// One new finding keeps medium effort on its native second-round path.
	if first {
		s.collector.Add(model.LlmComment{Path: "example.go", Content: "CAPACITY_REVIEW_FINDING"})
	}
	return s.promptSpy.CompletionsWithCtx(ctx, req)
}

func abundantCapacityEvidence(t *testing.T) *evidence.Bundle {
	t.Helper()
	bundle := testLocalEvidence(t, strings.Repeat("CAPACITY_ANALYZER_DETAIL ", 40))
	check := bundle.Checks[0]
	for i := 2; i <= 8; i++ {
		finding := evidence.Finding{
			RuleID: fmt.Sprintf("capacity-rule-%d", i), Path: "example.go", StartLine: i, EndLine: i,
			Level: "warning", Message: strings.Repeat("CAPACITY_ANALYZER_DETAIL ", 40),
		}
		check.Findings = append(check.Findings, finding)
	}
	bounded, err := evidence.New(bundle.BaseSHA, bundle.HeadSHA, []evidence.Check{check})
	if err != nil {
		t.Fatal(err)
	}
	return bounded
}

func partialEvidenceCapacity(t *testing.T) int {
	t.Helper()
	full := abundantCapacityEvidence(t).Context([]string{"example.go"}, evidence.MaxBytes)
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(full), &envelope); err != nil {
		t.Fatal(err)
	}
	var checks []map[string]json.RawMessage
	if err := json.Unmarshal(envelope["checks"], &checks); err != nil || len(checks) != 1 {
		t.Fatalf("invalid capacity fixture checks: %s %v", full, err)
	}
	var findings, consolidated []json.RawMessage
	if err := json.Unmarshal(checks[0]["findings"], &findings); err != nil || len(findings) != 8 {
		t.Fatalf("full capacity fixture lost findings: %s %v", full, err)
	}
	if err := json.Unmarshal(envelope["consolidated"], &consolidated); err != nil || len(consolidated) != 8 {
		t.Fatalf("full capacity fixture lost provenance: %s %v", full, err)
	}
	checks[0]["findings"], _ = json.Marshal(findings[:1])
	envelope["checks"], _ = json.Marshal(checks)
	envelope["consolidated"], _ = json.Marshal(consolidated[:1])
	envelope["omitted"] = json.RawMessage("7")
	one, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	// The admission owner uses at most two evidence bytes per residual token.
	// Derive the fixture from the actual one-finding wire shape, including provenance.
	return (len(one) + 33) / 2
}

func TestDispatchLocalEvidencePreservesFittingSingleton(t *testing.T) {
	const diff = "@@ -1,2 +1,3 @@\n package example\n-const value = \"before\"\n+const value = \"CAPACITY_DIFF_BEGIN\"\n+const tail = \"CAPACITY_DIFF_END\""
	const expectedSource = "Review <file path=\"example.go\">\n" + diff + "\n</file>"
	files := []model.Diff{{OldPath: "example.go", NewPath: "example.go", Diff: diff, Insertions: 2, Deletions: 1}}
	for _, tc := range []struct {
		name     string
		residual int
		omitted  bool
	}{
		{"no context capacity", 1, true},
		{"partial evidence capacity", partialEvidenceCapacity(t), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var controlMaxTokens, controlLimit, controlBaselineTokens int
			var controlMessages []llm.Message
			for _, withEvidence := range []bool{false, true} {
				name := "control"
				if withEvidence {
					name = "with evidence"
				}
				t.Run(name, func(t *testing.T) {
					spy := &evidenceCapacitySpy{}
					a := newManifestFlowAgentWithClient(t, files, nil, spy)
					spy.collector = a.args.CommentCollector
					a.args.Template.ApplyEffort(template.EffortMedium)
					a.args.Template.GroupingMinFiles = 4
					a.args.Template.GroupingBundleLineThreshold = 200
					baseline := a.buildMainTaskMessages(files, "", "", buildConcatenatedDiffs(files), "", "")
					if len(baseline) != 1 || baseline[0].ExtractText() != expectedSource {
						t.Fatalf("baseline must contain the complete specified diff: %+v", baseline)
					}
					baselineTokens := countMessagesTokens(baseline)
					if !withEvidence {
						controlBaselineTokens = baselineTokens
						controlMessages = append([]llm.Message(nil), baseline...)
						target := baselineTokens + tc.residual
						controlMaxTokens = (target*5 + 3) / 4
						for llmloop.PromptTokenLimit(controlMaxTokens) < target {
							controlMaxTokens++
						}
						controlLimit = llmloop.PromptTokenLimit(controlMaxTokens)
					}
					if !reflect.DeepEqual(baseline, controlMessages) || baselineTokens != controlBaselineTokens || controlLimit-baselineTokens != tc.residual {
						t.Fatalf("fixture drifted between control and evidence: baseline=%d control=%d limit=%d residual=%d", baselineTokens, controlBaselineTokens, controlLimit, tc.residual)
					}
					a.args.Template.MaxTokens = controlMaxTokens
					if withEvidence {
						a.args.LocalEvidence = abundantCapacityEvidence(t)
						unbounded := append(append([]llm.Message(nil), baseline...), llm.NewTextMessage("user", a.args.LocalEvidence.Context([]string{"example.go"}, localEvidencePromptBytes)))
						if countMessagesTokens(unbounded) <= controlLimit {
							t.Fatal("fixture must overflow the unchanged native cap with the old unconditional evidence append")
						}
					}
					comments, err := a.dispatchSubtasks(t.Context())
					if err != nil {
						t.Fatalf("dispatch fitting singleton: %v", err)
					}
					if len(comments) != 1 || comments[0].Path != "example.go" || comments[0].Content != "CAPACITY_REVIEW_FINDING" {
						t.Fatalf("first-round finding did not survive both rounds: %+v", comments)
					}
					manifest := finishManifestFlow(t, a)
					if manifest.TerminalState != session.StateComplete || manifest.RunFailure != nil || len(manifest.Coverage.Selected) != 1 || manifest.Coverage.Selected[0].Path != "example.go" || len(manifest.Coverage.Completed) != 1 || manifest.Coverage.Completed[0].Path != "example.go" || len(manifest.Coverage.Failed) != 0 || len(manifest.Coverage.Reused) != 0 || len(manifest.Coverage.Excluded) != 0 {
						t.Fatalf("evidence changed selected-file completion: %+v", manifest)
					}
					groups := a.FileGroups()
					if len(groups) != 1 || !reflect.DeepEqual(groups[0].Files, []string{"example.go"}) || len(a.fileGroups[0].Diffs) != 1 || a.fileGroups[0].Diffs[0].Diff != diff {
						t.Fatalf("singleton source/group changed: %+v", groups)
					}
					if a.args.Template.MaxTokens != controlMaxTokens || a.args.Template.ReviewRounds() != 2 || a.args.Template.GroupingMinFiles != 4 || a.args.Template.GroupingBundleLineThreshold != 200 || a.BudgetExceeded() {
						t.Fatalf("evidence changed token, effort, or grouping policy: %+v", a.args.Template)
					}
					warnings := a.Warnings()
					if withEvidence && tc.omitted {
						if len(warnings) != 1 || warnings[0].Type != "local_evidence_omitted" || warnings[0].File != "example.go" {
							t.Fatalf("missing observable omission warning: %+v", warnings)
						}
					} else if len(warnings) != 0 {
						t.Fatalf("unexpected warnings for fitting input: %+v", warnings)
					}
					spy.mu.Lock()
					defer spy.mu.Unlock()
					if len(spy.requests) != 2 || len(spy.prompts) != 2 {
						t.Fatalf("model requests=%d prompts=%d; want two medium-effort review requests", len(spy.requests), len(spy.prompts))
					}
					for i, request := range spy.requests {
						if len(request) < 1 || !reflect.DeepEqual(request[:1], controlMessages) || !strings.Contains(spy.prompts[i], expectedSource) {
							t.Fatalf("model did not receive the complete unchanged source: %+v", request)
						}
						if tokens := countMessagesTokens(request); tokens > controlLimit || llmloop.CountMessagesTokens(request) > controlLimit {
							t.Fatalf("model received %d tokens above native cap %d", tokens, controlLimit)
						}
						if strings.Contains(spy.prompts[i], "OTHER_FILE_SENTINEL") {
							t.Fatal("out-of-scope evidence reached the model")
						}
						if !withEvidence || tc.omitted {
							if !reflect.DeepEqual(request, controlMessages) {
								t.Fatalf("no-capacity/control request changed: %+v", request)
							}
							continue
						}
						if len(request) != 2 {
							t.Fatalf("want source plus bounded evidence, got %d messages", len(request))
						}
						var context struct {
							Error   string `json:"error"`
							Total   int    `json:"total"`
							Matched int    `json:"matched"`
							Omitted int    `json:"omitted"`
							Checks  []struct {
								Findings []evidence.Finding `json:"findings"`
							} `json:"checks"`
						}
						text := request[1].ExtractText()
						if err := json.Unmarshal([]byte(text), &context); err != nil {
							t.Fatalf("bounded context must be complete JSON: %v", err)
						}
						if context.Error != "" || context.Total != 9 || context.Matched != 8 || context.Omitted != 7 || len(context.Checks) != 1 || len(context.Checks[0].Findings) != 1 {
							t.Fatalf("lost explicit scope/omission accounting: %s", text)
						}
						finding := context.Checks[0].Findings[0]
						if finding.Path != "example.go" || finding.Message != strings.Repeat("CAPACITY_ANALYZER_DETAIL ", 40) || len(text) > 2*tc.residual {
							t.Fatalf("finding was truncated or context exceeded residual bytes: %s", text)
						}
					}
				})
			}
		})
	}
}
