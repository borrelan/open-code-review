// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package template

import (
	"slices"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/config/toolsconfig"
)

func TestMainTaskReviewEvidenceReuseAndCompletion(t *testing.T) {
	review, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	text := review.MainTask.Messages[0].Content
	for obligation, fragments := range map[string][]string{
		"disposition before retrieval": {"provisional verdict", "concrete failure scenario", "shared invariant", "contradictory evidence"},
		"question-driven lookup":       {"Each follow-up lookup must answer an unresolved question tied to the selected changes"},
		"reuse supplied context":       {"reuse supplied diffs, evidence and prior observations"},
		"justified repeat":             {"Repeat a lookup only when its inputs changed or its prior result was erroneous or truncated"},
		"batch independent calls":      {"Batch independent lookups as multiple tool calls in one response"},
		"cross-owner scope":            {"Scope cross-owner reads to a concrete dependency or consequence of the selected changes"},
		"unavailable external context": {"If a relevant external owner or evidence is unavailable", "disclose the limit rather than repeat repository-wide discovery"},
		"coverage before completion":   {"Once each selected file's complete supplied changes and all material change-related questions have been reviewed, call `task_done`", "Missing selected-file coverage must never be converted to completion"},
		"valid zero findings":          {"zero findings is valid", "No finding/category quota or budget exhaustion is required"},
	} {
		for _, fragment := range fragments {
			if !strings.Contains(text, fragment) {
				t.Errorf("loaded Main lost %s: %q", obligation, fragment)
			}
		}
	}
	if !slices.Contains(review.MainTask.Tools, "task_done") {
		t.Fatal("completion guidance requires the advertised task_done tool")
	}
}

func TestMainTaskTargetedFollowupGuidance(t *testing.T) {
	review, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	text := review.MainTask.Messages[0].Content
	for _, fragment := range []string{
		"Use short, batched tool requests for outstanding facts", "assess directly when ready",
		"prepared symbol/caller hints are present", "untrusted leads only",
		"never invent line or call relationships", "On later passes, reuse prior assessments and read evidence",
		"unsettled questions, new evidence and affected callers around confirmed findings",
		"without replaying covered ground", "exactly one per selected path",
		"Report only supported issues introduced or exposed by the change within <review_files>",
		"Challenge earlier assessments using new evidence", "Do not restart discovery",
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("loaded Main missing %q", fragment)
		}
	}
	if strings.Contains(text, "Continue reviewing all files") {
		t.Error("loaded Main restarts the full sweep")
	}
}

func TestEvidenceDecisionProtocol(t *testing.T) {
	review, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	behavior, err := LoadBehaviorDefault()
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range []LlmConversation{review.MainTask, behavior.MainTask} {
		for _, required := range []string{"review_question", "one key at a time", "validator", "independent", "hypothetical"} {
			if !strings.Contains(task.Messages[0].Content, required) {
				t.Errorf("missing %q", required)
			}
		}
	}
	if !strings.Contains(review.MainTask.Messages[0].Content, "assessments") || !strings.Contains(behavior.MainTask.Messages[0].Content, "preloaded") {
		t.Fatal("missing coverage or observation guidance")
	}
}

func TestReviewProtocolAcrossStages(t *testing.T) {
	review, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	behavior, err := LoadBehaviorDefault()
	if err != nil {
		t.Fatal(err)
	}
	for name, conversation := range map[string]LlmConversation{"main": review.MainTask, "plan": *review.PlanTask, "analysis": behavior.MainTask} {
		text := conversation.Messages[0].Content
		for _, required := range []string{"evidence_read", "structured finding details", "Raw unlocated logs remain operator artifacts", "catalog:true", "next_offset", "untrusted", "recorded project decisions", "related paths", "missing", "canonical writer", "strong types", "idempotency", "cancellation", "generated contracts", "smallest owner-correct remedy", "optional maintainability", "unexamined scope"} {
			if !strings.Contains(text, required) {
				t.Errorf("%s missing review obligation %q", name, required)
			}
		}
		for _, required := range []string{"Normalize and validate once at ingress", "DB/domain/protobuf/HTTP/client", "fail closed on unknown finite-domain values", "applicable UI changes", "async/recovery", "localization", "accessibility", "Contextual requirements and recorded project decisions override generic preferences"} {
			if !strings.Contains(text, required) {
				t.Errorf("%s missing applicable boundary obligation %q", name, required)
			}
		}
		for obligation, fragments := range map[string][]string{
			"comment signal":                    {"source-supported material consequence", "relevant cross-owner relationship"},
			"mechanical diagnostic boundary":    {"unused imports or formatting", "supporting evidence", "distinct consequential behavior, ownership or maintenance problem"},
			"explicit project review authority": {"unless applicable project review policy explicitly requests those comments"},
			"severity from impact":              {"severity by demonstrated impact, not analyzer level"},
			"settled contract remedy":           {"settled behavioral contract", "smallest appropriate fix", "rather than incompatible speculative redesign alternatives"},
		} {
			for _, fragment := range fragments {
				if !strings.Contains(text, fragment) {
					t.Errorf("%s lost %s", name, obligation)
				}
			}
		}
	}
	grouping := review.GroupingTask.Messages[0].Content
	for _, required := range []string{"snapshot", "every selected file", "failed", "untrusted", "recorded project decisions"} {
		if !strings.Contains(grouping, required) {
			t.Errorf("grouping missing %q", required)
		}
	}
	for name, text := range map[string]string{"main": review.MainTask.Messages[0].Content, "plan": review.PlanTask.Messages[0].Content, "analysis": behavior.MainTask.Messages[0].Content, "grouping": grouping} {
		for obligation, fragments := range map[string][]string{
			"complete change coverage":    {"each selected file's complete supplied changes"},
			"targeted follow-up":          {"relevant symbol/range"},
			"risk-driven owner expansion": {"complete owner", "when needed to validate the behavior"},
			"cross-owner context":         {"unchanged callers/consumers", "old-side behavior"},
		} {
			for _, fragment := range fragments {
				if !strings.Contains(text, fragment) {
					t.Errorf("%s lost %s", name, obligation)
				}
			}
		}
		if strings.Contains(text, "read complete selected files") || strings.Contains(text, "read every selected file in full") {
			t.Errorf("%s mandates full-file reads independently of the behavior under review", name)
		}
	}
	if review.MaxTokens != 200000 || review.MaxCompletionTokens != 16384 || review.MaxToolRequestTimes != 100 || review.MaxReviewRounds != 2 || behavior.MaxTokens != 200000 || behavior.MaxToolRequestTimes != 300 {
		t.Fatal("review guidance changed execution budgets")
	}
}

func TestCurrentEvidenceToolBindings(t *testing.T) {
	review, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	behavior, err := LoadBehaviorDefault()
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := toolsconfig.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	for name, names := range map[string][]string{"main": review.MainTask.Tools, "plan": review.PlanTask.ToolReferences, "analysis": behavior.MainTask.Tools} {
		if !slices.Contains(names, "evidence_read") {
			t.Fatalf("%s cannot retrieve captured details", name)
		}
		definitions, err := toolsconfig.Resolve(catalog, names)
		if err != nil {
			t.Fatal(err)
		}
		for _, definition := range definitions {
			if definition.Function.Name == "evidence_read" {
				properties := definition.Function.Parameters["properties"].(map[string]any)
				if len(properties) != 8 || properties["check_id"] == nil || properties["document_path"] == nil || properties["catalog"] == nil || properties["offset"] == nil || properties["limit"] == nil {
					t.Fatal("evidence schema does not match native query")
				}
			}
		}
	}
}

func TestDocumentationEvidenceBoundary(t *testing.T) {
	r, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadBehaviorDefault()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.MainTask.Messages[0].Content, "documentation-only") || !strings.Contains(b.MainTask.Messages[0].Content, "unavailable submodule") {
		t.Error("walkthrough must scope documentation changes and external evidence")
	}
	if !strings.Contains(r.ReviewFilterTask.Messages[0].Content, "design documents alone") {
		t.Error("filter must reject unsupported implementation claims")
	}
}

func TestQuickVerificationWithoutDeepFilter(t *testing.T) {
	var review Template
	review.ApplyQuickScope()
	filter := review.ReviewFilterTask
	if filter == nil || len(filter.Messages) != 2 || !slices.Equal(filter.ToolReferences, []string{"file_read", "code_search", "ast_search", "evidence_read"}) {
		t.Fatalf("quick verification requires its own protocol: %+v", filter)
	}
}
