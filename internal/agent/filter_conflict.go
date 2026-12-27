// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"encoding/json"
	"strings"

	"github.com/alibaba/open-code-review/internal/llm"
)

type filterCorrection string

const (
	missingDecision      filterCorrection = "The response contained no usable decision. Call exactly one tool now using the supplied evidence. Use approve_all_comments to keep all or report_incorrect_comments with analysis and nonempty comment_ids to remove. Prose alone cannot settle the review."
	emptyRemoval         filterCorrection = "The empty removal list was invalid. Decide again using the same evidence. Call approve_all_comments to keep all, or report_incorrect_comments with at least one valid comment ID to remove."
	conflictingDecisions filterCorrection = "The previous filter decisions conflicted. Replace the earlier output instructions. Reassess each original candidate against the evidence independently. Call resolve_review_conflict once, covering every ID exactly once. Give the deciding evidence for each verdict. Keep separate supported issues even on the same line. Mark the verdict unresolved if the evidence cannot settle it."
)

var conflictTools = []llm.ToolDef{{Type: "function", Function: llm.FunctionDef{
	Name: "resolve_review_conflict", Description: "Settle each candidate against the original evidence. Return one reasoned decision per candidate ID.",
	Parameters: map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"decisions"},
		"properties": map[string]any{"decisions": map[string]any{
			"type": "array", "minItems": 1, "items": map[string]any{
				"type": "object", "additionalProperties": false, "required": []string{"id", "decision", "reason"},
				"properties": map[string]any{
					"id":       map[string]any{"type": "string"},
					"decision": map[string]any{"type": "string", "enum": []string{"keep", "remove", "unresolved"}},
					"reason":   map[string]any{"type": "string", "minLength": 1},
				},
			},
		}},
	},
}}}

// The original candidates remain untouched until every ID has one verdict.
func resolveFilterConflict(calls []llm.ToolCall, total int) map[int]struct{} {
	if len(calls) != 1 || calls[0].Function.Name != "resolve_review_conflict" {
		return nil
	}
	args := filterObject(calls[0].Function.Arguments)
	var rows []json.RawMessage
	if len(args) != 1 || json.Unmarshal(args["decisions"], &rows) != nil || len(rows) != total {
		return nil
	}
	seen := make(map[int]struct{}, total)
	removed := make(map[int]struct{})
	for _, row := range rows {
		fields := filterObject(string(row))
		var id, decision, reason string
		if len(fields) != 3 || json.Unmarshal(fields["id"], &id) != nil || json.Unmarshal(fields["decision"], &decision) != nil || json.Unmarshal(fields["reason"], &reason) != nil || strings.TrimSpace(reason) == "" {
			return nil
		}
		idx, valid := filterIndex(id, total)
		if _, duplicate := seen[idx]; !valid || duplicate {
			return nil
		}
		seen[idx] = struct{}{}
		switch decision {
		case "keep":
		case "remove":
			removed[idx] = struct{}{}
		default:
			return nil
		}
	}
	return removed
}
