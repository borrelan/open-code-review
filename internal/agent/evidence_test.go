// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/config/template"
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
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
