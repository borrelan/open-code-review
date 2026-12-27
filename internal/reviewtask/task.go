// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package reviewtask

import (
	"context"
	"github.com/alibaba/open-code-review/internal/config/template"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/tool"
	"maps"
)

type Deps struct {
	Quick             bool
	ScopedGroups      bool
	LLMClient         llm.LLMClient
	Model             string
	Template          template.Template
	Tools             *tool.Registry
	MainToolDefs      []llm.ToolDef
	CommentCollector  *tool.CommentCollector
	CommentWorkerPool *CommentWorkerPool
	Session           *session.SessionHistory
	// DiffLookup is consulted by the code_comment tool path to resolve
	// line numbers against the file's diff (or against full file content
	// in scan mode — scan adapters return a synthetic Diff whose
	// NewFileContent is the whole file and Diff is empty).
	DiffLookup func(path string) *model.Diff

	// AllDiffs returns every diff this run reviews, for re-filing a comment
	// whose ExistingCode belongs to a different file than the one it was filed
	// against (diff.RelocateAcrossFiles). It is the reviewed set rather than
	// every parsed diff on purpose: re-filing a comment onto a path the run
	// excluded would point the reader at a file this review never covered.
	// When nil, cross-file re-filing is skipped and only same-file resolution
	// applies.
	AllDiffs func() []model.Diff

	// NewRequestMeta builds the retry-report identity for one logical LLM
	// request. Non-nil only for review: the retry report describes ocr review,
	// and this Runner is shared with scan (internal/scan.Agent calls RunMainTask),
	// so main_task, memory compression and re-location all run under both modes.
	//
	// The gate has to be this field rather than a Provider string, because an
	// empty provider is a legitimate value for an unnamed endpoint — it cannot
	// double as "identity disabled". Leaving it nil (what scan does) keeps every
	// request exactly as it was before request identity existed.
	//
	// requestNo must be the RequestNo of the session.TaskRecord already created
	// for this request, so the report joins against the session JSONL.
	NewRequestMeta func(filePath string, taskType session.TaskType, requestNo int) llm.RequestMeta

	// MaxTokensBudget, when > 0, is the run's aggregate token budget
	// (input+output across every LLM call on this Runner). RunMainTask checks
	// it before each round and stops with StopTokenBudget once the running
	// total is over it, so a single long conversation cannot outrun a budget
	// that the caller's dispatch gate only evaluates between subtasks. 0 =
	// unlimited, which is also what scan and every existing caller get by
	// default.
	MaxTokensBudget int64
}

type Runner struct {
	*llmloop.Runner
	deps               Deps
	toolFailureStreak  toolFailureStreakState
	assessmentsEnabled bool
}

func NewRunner(deps Deps) *Runner {
	defs, assessmentsEnabled := assessmentToolDefs(deps.MainToolDefs, deps.ScopedGroups, deps.Quick)
	deps.MainToolDefs = defs
	finalInstructions := "Your review budget is exhausted. This is your FINAL round. You may ONLY:\n" +
		"- Call code_comment to submit any findings you have identified but not yet reported.\n" +
		"- Call task_done if you have nothing more to report.\n" +
		"No other tools are available. Do not attempt further analysis."
	if assessmentsEnabled {
		finalInstructions = "FINAL round. Submit any outstanding verified findings with code_comment if available. " +
			"Always finish with task_done in the same response, even when reporting findings. " +
			"Use DONE only after reviewing every selected path, with one specific entry per path in assessments. " +
			"Use FAILED if coverage is incomplete. Do not investigate further."
	}
	runner := &Runner{deps: deps, assessmentsEnabled: assessmentsEnabled}
	messages := make([]llmloop.MessageTemplate, 0, len(deps.Template.MemoryCompressionTask.Messages))
	for _, message := range deps.Template.MemoryCompressionTask.Messages {
		messages = append(messages, llmloop.MessageTemplate{Role: message.Role, Content: message.Content})
	}
	var bind func(context.Context, []llm.ToolDef) []llm.ToolDef
	if deps.Quick && assessmentsEnabled {
		bind = func(ctx context.Context, tools []llm.ToolDef) []llm.ToolDef {
			paths, _ := ctx.Value(assessmentPathsKey{}).([]string)
			if len(paths) == 0 {
				return tools
			}
			bound, _ := assessmentToolDefs(tools, true, true, paths...)
			return bound
		}
	}
	runner.Runner = llmloop.NewRunner(llmloop.Deps{
		LLMClient:       deps.LLMClient,
		Model:           deps.Model,
		Session:         deps.Session,
		NewRequestMeta:  deps.NewRequestMeta,
		MaxTokensBudget: deps.MaxTokensBudget,
	}, llmloop.Task{
		BindTools: bind,
		ToolDefs:  llmloop.ReviewTools(deps.MainToolDefs, assessmentsEnabled),
		ExecuteTool: func(ctx context.Context, key string, call llm.ToolCall, record *session.TaskRecord, thinking string) llmloop.ToolOutcome {
			checkpoint := runner.executeToolCall(ctx, key, call, record, thinking)
			content := checkpoint.Data
			action := llmloop.Continue
			if checkpoint.Failed {
				action = llmloop.Fail
			} else if checkpoint.Completed {
				action = llmloop.Complete
				content = "Task completed successfully."
				if paths, _ := ctx.Value(assessmentPathsKey{}).([]string); len(paths) > 0 {
					action = llmloop.CompleteReview
					content = "Review this batch's tool results, correct any errors and submit task_done once with all assessments. Do not repeat accepted comments."
				}
			} else if checkpoint.CommentAccepted {
				action = llmloop.CommentAccepted
			}
			return llmloop.ToolOutcome{Content: content, Action: action, Receipt: checkpoint.Receipt, ObservedRead: checkpoint.ObservedRead}
		},
		MaxRounds:            deps.Template.MaxToolRequestTimes,
		MaxContextTokens:     deps.Template.MaxTokens,
		MaxCompletionTokens:  deps.Template.CompletionTokenLimit(),
		EmptyResponseMessage: "You did not successfully call any tools. Please try again or use task_done if finished.",
		Compression: llmloop.CompressionPolicy{
			Messages:        messages,
			SummaryTemplate: "\n\n<previous_review_summary>\n{{summary}}\n</previous_review_summary>",
		},
		Grace: llmloop.GracePolicy{
			Tools:    graceRoundToolDefs(deps.MainToolDefs),
			Messages: []llm.Message{llm.NewTextMessage("user", finalInstructions)},
		},
	})
	return runner
}

// MaxQuestionChars bounds one follow-up question across the prompt, schema and validator.
const MaxQuestionChars = 512

func assessmentToolDefs(defs []llm.ToolDef, scoped, quick bool, paths ...string) ([]llm.ToolDef, bool) {
	if !scoped {
		return defs, false
	}
	out := append([]llm.ToolDef(nil), defs...)
	enabled := false
	for i := range out {
		if out[i].Type != "function" || out[i].Function.Name != "task_done" {
			continue
		}
		enabled = true
		params := maps.Clone(out[i].Function.Parameters)
		if params == nil {
			params = map[string]any{"type": "object"}
		}
		properties, _ := params["properties"].(map[string]any)
		properties = maps.Clone(properties)
		if properties == nil {
			properties = make(map[string]any)
		}
		if state, ok := properties["state"].(map[string]any); ok && state != nil {
			state = maps.Clone(state)
			state["description"] = "Supply explicit DONE with assessments for all selected paths, or FAILED if unable to complete."
			properties["state"] = state
		}
		fields := map[string]any{
			"path":       map[string]any{"type": "string"},
			"assessment": map[string]any{"type": "string", "minLength": 1},
		}
		if quick {
			fields["question"] = map[string]any{"type": "string", "minLength": 1, "maxLength": MaxQuestionChars, "description": "Optional unresolved material question for a deeper review. Omit when settled."}
		}
		assessment := map[string]any{
			"type":        "array",
			"description": "For a scoped review group, attest exactly once per selected path with a short specific review disposition. Do not claim completion for unreviewed changes.",
			"items": map[string]any{
				"type":                 "object",
				"properties":           fields,
				"required":             []string{"path", "assessment"},
				"additionalProperties": false,
			},
		}
		if len(paths) > 0 {
			fields["path"] = map[string]any{"type": "string", "enum": paths}
			assessment["minItems"] = len(paths)
			assessment["maxItems"] = len(paths)
		}
		properties["assessments"] = assessment
		params["properties"] = properties
		out[i].Function.Parameters = params
		out[i].Function.RawDefinition = nil
		if quick {
			out[i].Function.Description = "Finish this group once. DONE requires one assessment for each allowed path. Include optional questions within their assessment. FAILED signals incomplete coverage."
			continue
		}
		out[i].Function.Description += " For scoped review groups, DONE requires assessments for every selected path. Submit it once, after receiving all requested evidence. Only code_comment may accompany it; FAILED remains available when review cannot complete."
	}
	return out, enabled
}

// RequiresAssessments reports whether scoped completion needs a disposition
// for every selected path, even if some already have inline findings.
func (r *Runner) RequiresAssessments() bool { return r.assessmentsEnabled }

func (r *Runner) RunMainTask(ctx context.Context, messages []llm.Message, taskKey string) (bool, llmloop.MainLoopStop, error) {
	result, err := r.Run(ctx, messages, taskKey)
	if result.StopReason == llmloop.StopMaxRounds || result.StopReason == llmloop.StopTokenBudget {
		r.recordGraceRoundLimit(taskKey, result.StopReason, result.Completed)
	}
	return result.Completed, result.StopReason, err
}

// CollectPendingComments awaits any async comment-processing workers and
// returns the aggregated comments from the collector. Safe to call once
// per session at the end.
func (r *Runner) CollectPendingComments() []model.LlmComment {
	if r.deps.CommentWorkerPool != nil {
		r.deps.CommentWorkerPool.Await()
	}
	return r.deps.CommentCollector.Comments()
}

// WarningReviewLimitReached is the warning type RunMainTask records when a
// declared budget — the tool-request rounds (StopMaxRounds) or the aggregate
// token budget (StopTokenBudget) — spends the main loop's last round and sends
// the task into its grace round. Callers publish warnings in their JSON and
// terminal output, and the warning keeps a spent limit visible even when the
// grace round completes the task: by design the completion alone would look
// like an untruncated review.
const WarningReviewLimitReached = "review_limit_reached"

// recordGraceRoundLimit records which declared budget reached its grace round,
// and the round's verdict on the task. The verdict is part of the message
// because completion and its absence send a reader — or a JSON consumer — to
// opposite conclusions about the same limit.
func (r *Runner) recordGraceRoundLimit(taskKey string, stop llmloop.MainLoopStop, completed bool) {
	outcome := "the grace round did not complete the task"
	if completed {
		outcome = "the grace round completed the task"
	}
	r.RecordWarning(WarningReviewLimitReached, taskKey, stop.Reason()+"; "+outcome)
}

// graceRoundToolDefs returns the subset of tool definitions containing only
// code_comment and task_done.
func graceRoundToolDefs(defs []llm.ToolDef) []llm.ToolDef {
	out := make([]llm.ToolDef, 0, 2)
	for _, d := range defs {
		if d.Function.Name == "code_comment" || d.Function.Name == "task_done" {
			out = append(out, d)
		}
	}
	return out
}
