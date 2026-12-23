// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package llmloop

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/session"
)

const questionField = "review_question"

type questionSchema map[string]any

func reviewDecision(task Task) string {
	finish := "task_done"
	instruction := "Submit supported comments and task_done with assessments for every reviewed path once all selected changes are covered."
	if task.MainTaskType == session.AnalysisTask {
		finish = "submit_analysis"
		instruction = "Check every material area of the change inventory against observed patches. If covered, call submit_analysis with exact observation IDs including leading zeros (e.g. [[obs-000001]]) and explicit limits. Leave the finding hunt to the reviewer."
	}
	var scoped, canFinish bool
	for _, def := range task.ToolDefs {
		canFinish = canFinish || def.Function.Name == finish
		if def.Function.Name == "evidence_read" {
			props, _ := def.Function.Parameters["properties"].(map[string]any)
			_, scoped = props[questionField].(questionSchema)
		}
	}
	if !scoped || !canFinish {
		return ""
	}
	return "Decide now using the evidence above. " + instruction + " Do not rephrase answered questions or seek exhaustive negative proof. Only if blocked, batch the remaining independent reads and identify what new fact would reverse your decision."
}

// ReviewTools keeps the model's investigation contract separate from provider
// arguments. The shared catalog also serves scan, planning and restricted turns.
func ReviewTools(defs []llm.ToolDef) []llm.ToolDef {
	if !slices.ContainsFunc(defs, func(d llm.ToolDef) bool { return d.Type == "function" && d.Function.Name == "evidence_read" }) {
		return defs
	}
	out := slices.Clone(defs)
	for i := range out {
		f := &out[i].Function
		switch f.Name {
		case "file_read", "file_read_diff", "file_find", "code_search", "ast_search", "evidence_read", "context_read":
		default:
			continue
		}
		props, ok := f.Parameters["properties"].(map[string]any)
		if !ok || props == nil || props[questionField] != nil {
			continue
		}
		f.Parameters = maps.Clone(f.Parameters)
		props = maps.Clone(props)
		props[questionField] = questionSchema{"type": "string", "minLength": 1, "description": "Which specific changed behavior or verdict hinges on this missing fact? Give a short question, not a search plan. Request all independent facts together."}
		f.Parameters["properties"] = props
		required, _ := f.Parameters["required"].([]any)
		required = append(slices.Clone(required), questionField)
		if end, ok := props["end_line"].(map[string]any); f.Name == "file_read" && ok && end != nil {
			end = maps.Clone(end)
			end["description"] = "Required inclusive end line. Use the diff or search hits to request the relevant function or block. Expand to the whole owner when necessary."
			props["end_line"] = end
			if !slices.Contains(required, any("end_line")) {
				required = append(required, "end_line")
			}
		}
		if f.Name == "code_search" && props["use_perl_regexp"] != nil {
			props["use_perl_regexp"] = map[string]any{"type": "boolean", "description": "Required. Set true for regex, including alternatives like left|right. Set false to search for exact text including literal punctuation."}
			if !slices.Contains(required, any("use_perl_regexp")) {
				required = append(required, "use_perl_regexp")
			}
		}
		f.Parameters["required"] = required
		f.RawDefinition = nil
	}
	return out
}

// Retain the question in the original response and wire replay, but never
// forward model commentary to a source reader or include it in a lookup key.
func providerCall(def llm.FunctionDef, call llm.ToolCall) (llm.ToolCall, string) {
	props, _ := def.Parameters["properties"].(map[string]any)
	if _, scoped := props[questionField].(questionSchema); !scoped {
		return call, ""
	}
	var args map[string]json.RawMessage
	var question string
	if json.Unmarshal([]byte(call.Function.Arguments), &args) != nil || json.Unmarshal(args[questionField], &question) != nil || strings.TrimSpace(question) == "" {
		return call, "Error: supply review_question identifying a material missing fact, or submit the supported review."
	}
	if def.Name == "file_read" && props["end_line"] != nil && (args["end_line"] == nil || string(args["end_line"]) == "null") {
		return call, "Error: supply end_line for the relevant source range. Expand as needed."
	}
	if def.Name == "code_search" && props["use_perl_regexp"] != nil {
		switch string(args["use_perl_regexp"]) {
		case "true", "false":
		default:
			return call, "Error: set use_perl_regexp to true for regex alternatives or false for literal text."
		}
	}
	delete(args, questionField)
	raw, err := json.Marshal(args)
	if err != nil {
		return call, "Error: invalid read arguments."
	}
	call.Function.Arguments = string(raw)
	return call, ""
}
