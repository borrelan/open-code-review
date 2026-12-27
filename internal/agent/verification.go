// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	allowedext "github.com/alibaba/open-code-review/internal/config/allowlist"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/tool"
)

func (a *Agent) investigations(path string) []string {
	if !a.args.Quick {
		return nil
	}
	var out []string
	for _, w := range a.Warnings() {
		if w.Type == "investigation_needed" && w.File == path {
			out = append(out, w.Message)
		}
	}
	return out
}

func (a *Agent) filterFailure(reason string) string {
	if a.args.Quick {
		return reason + "; unverified candidates withheld"
	}
	return reason + "; candidates retained without validation"
}

// Only fixed instructions and generated IDs belong in the system message.
func verificationTasks(comments []model.LlmComment) string {
	var b strings.Builder
	for i, cm := range comments {
		text := strings.ToLower(cm.Content)
		goal := "Trace a reachable input through the changed branch to an incorrect outcome."
		switch cm.Category {
		case "documentation":
			goal = "Compare the statement with its authoritative contract or implementation."
		case "test":
			goal = "Identify the regression that current assertions would miss and check existing coverage."
		case "performance":
			goal = "Trace a reachable workload and show the added work or allocation."
		case "style":
			goal = "Require an explicit repository policy witness. An example of the style or bundled guidance cannot establish a project rule."
		case "maintainability":
			goal = "Show an existing responsibility or contract harmed by this change, not hypothetical future reuse."
		}
		if rustMoveClaim(cm) {
			goal = "Check the actual type definition for a non-Copy field or Drop implementation. A use site, reference or dependency version cannot prove a move error. Missing type evidence means unresolved."
		}
		if cm.SuggestionCode != "" {
			goal += " Validate the proposed fix against its caller, failure and recovery paths. Withhold unsafe remedies."
		}
		fmt.Fprintf(&b, "c-%d: %s", i, goal)
		for _, rule := range []struct {
			terms []string
			check string
		}{
			{[]string{"validat", "guard", "sanitize", "unchecked"}, "Check upstream and downstream guards and transformations."},
			{[]string{"concurrent", "race ", "lock", "thread", "atomic", "async"}, "Trace shared state, overlapping accesses and synchronization."},
			{[]string{"duplicat", "reuse", "repeated", "twice", "second call"}, "Find both actual call sites or equivalent implementations and prove identity, lifetime and compatibility."},
			{[]string{"layer", "architectur", "dependenc", "cycle"}, "Check the dependency edge and applicable architecture decision."},
			{[]string{"unused", "dead code", "never called"}, "Check references, exports, registration and indirect use."},
			{[]string{"untested", "missing test", "coverage"}, "Find the regression and inspect existing assertions."},
		} {
			if slices.ContainsFunc(rule.terms, func(term string) bool { return strings.Contains(text, term) }) {
				b.WriteString(" " + rule.check)
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

type verificationRound struct {
	tools   []llm.ToolDef
	sources []string
}

func newVerificationRound(reads []llm.ToolDef, total int) *verificationRound {
	ids := make([]string, total)
	for i := range ids {
		ids[i] = fmt.Sprintf("c-%d", i)
	}
	params := map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"decisions"},
		"properties": map[string]any{"decisions": map[string]any{
			"type": "array", "minItems": total, "maxItems": total,
			"items": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"id", "decision", "reason", "change", "witness"},
				"properties": map[string]any{
					"id":       map[string]any{"type": "string", "enum": ids},
					"decision": map[string]any{"type": "string", "enum": []string{"verified", "disproven", "unresolved"}},
					"reason":   map[string]any{"type": "string", "minLength": 1, "description": "Brief deciding fact or unanswered material question."},
					"question": map[string]any{"type": "string", "minLength": 1, "description": "Optional separate follow-up question for unresolved decisions only."},
					"change":   map[string]any{"type": "string", "description": "Empty string unless verified. One exact + or - line including its prefix from this file."},
					"witness":  map[string]any{"type": "string", "description": "Empty string unless verified. Quote a distinct source line or excerpt proving the trigger, without line numbers. Never repeat the changed line."},
				}}}}}
	decide := llm.ToolDef{Type: "function", Function: llm.FunctionDef{Name: "verify_findings", Description: "Return one independent evidence decision per candidate.", Parameters: params}}
	return &verificationRound{tools: append([]llm.ToolDef{decide}, reads...)}
}

type verificationDecision struct {
	Decision        string
	Reason          string
	missingCitation bool
}

// Never discard a settled sibling decision to repair a malformed citation.
func missingBatchCitations(rows []verificationDecision) bool {
	return len(rows) > 0 && !slices.ContainsFunc(rows, func(row verificationDecision) bool { return !row.missingCitation })
}

func parseVerification(raw string, comments []model.LlmComment, files []model.Diff, sources []string) []verificationDecision {
	fields := filterObject(raw)
	var rows []json.RawMessage
	if len(fields) != 1 || json.Unmarshal(fields["decisions"], &rows) != nil || len(rows) != len(comments) {
		return nil
	}
	decisions := make([]verificationDecision, len(rows))
	for _, row := range rows {
		f := filterObject(string(row))
		var id, decision, reason, change, witness, question string
		dest := map[string]*string{"id": &id, "decision": &decision, "reason": &reason, "change": &change, "witness": &witness, "question": &question}
		for k, v := range f {
			// Null optional citations are absent. A verified decision still
			// needs both nonempty citations to pass groundedClaim below.
			if (k == "change" || k == "witness") && string(v) == "null" {
				continue
			}
			target := dest[k]
			if target == nil || string(v) == "null" || json.Unmarshal(v, target) != nil {
				return nil
			}
		}
		i, ok := filterIndex(id, len(rows))
		if !ok || decisions[i].Decision != "" {
			return nil
		}
		// Some providers populate every optional field. Only the exact
		// empty string on a settled decision means no follow-up.
		if _, present := f["question"]; present && (decision == "unresolved" || question != "") {
			question = strings.TrimSpace(question)
			if decision != "unresolved" || question == "" {
				return nil
			}
			// The journal retains both fields in the original tool call.
			// An unproven rationale must not be prefixed to a public question.
			if _, provided := f["reason"]; provided && strings.TrimSpace(reason) == "" {
				return nil
			}
			reason = question
		}
		if strings.TrimSpace(reason) == "" {
			return nil
		}
		missing := decision == "verified" && (strings.TrimSpace(change) == "" || strings.TrimSpace(witness) == "")
		switch decision {
		case "verified":
			if !groundedClaim(comments[i].Path, change, witness, files, sources) {
				decision = "unresolved"
				reason = fmt.Sprintf("Which changed line and reachable trigger support candidate %s at line %d? The supplied citation could not be confirmed.", id, comments[i].StartLine)
			} else if emptyHandler.MatchString(comments[i].SuggestionCode) {
				decision = "unresolved"
				reason = fmt.Sprintf("How would the proposed change at line %d preserve failure reporting and recovery instead of silently discarding errors?", comments[i].StartLine)
			} else if rustMoveClaim(comments[i]) && !moveWitness(comments[i].Content, witness) {
				decision = "unresolved"
				reason = fmt.Sprintf("Which type definition or Drop implementation proves the value at line %d cannot be copied?", comments[i].StartLine)
			} else if name := unsupportedCall(comments[i].Content, change, witness); name != "" {
				decision = "unresolved"
				reason = fmt.Sprintf("Which implementation, test or contract supports the claimed behavior of %s at line %d?", name, comments[i].StartLine)
			}
		case "unresolved", "disproven":
		default:
			return nil
		}
		decisions[i] = verificationDecision{decision, reason, missing}
	}
	return decisions
}

var (
	// An empty handler in a proposed edit needs review even if the underlying defect is real.
	emptyHandler = regexp.MustCompile(`\bcatch\s*(?:\(\s*(?:async\s*)?(?:\([^()]*\)|[\w$]+)\s*=>|(?:\([^()]*\))?)\s*\{\s*\}`)
	moveClaim    = regexp.MustCompile("(?i)\\b(?:E0507|non[- ]copy|(?:not|doesn't|cannot|isn't)(?: implement)? +`?Copy)\\b")
	typeOwner    = regexp.MustCompile(`\b(struct|enum|impl\s+Drop\s+for)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	ownedField   = regexp.MustCompile(`[(,:]\s*(?:String\b|(?:Vec|Box|Rc|Arc)\s*<)`)
	copyTrait    = regexp.MustCompile(`\bCopy\b`)
)

func rustMoveClaim(c model.LlmComment) bool {
	return strings.HasSuffix(c.Path, ".rs") && moveClaim.MatchString(c.Content)
}

// A borrow proves where the value came from, not its type's capabilities.
// Require positive evidence. Missing derives alone do not rule out a manual impl.
func moveWitness(claim, witness string) bool {
	if strings.Contains(witness, "//") || strings.Contains(witness, "/*") || strings.Contains(witness, `"`) {
		return false
	}
	owner := typeOwner.FindStringSubmatch(witness)
	if owner == nil || copyTrait.MatchString(witness) || !slices.Contains(changedName.FindAllString(claim, -1), owner[2]) {
		return false
	}
	if strings.HasPrefix(owner[1], "impl") {
		return true
	}
	body, _, _ := strings.Cut(strings.SplitN(witness, owner[0], 2)[1], "}")
	body, _, _ = strings.Cut(body, ";")
	return ownedField.MatchString(body)
}

// A citation about an argument cannot establish the behavior of a named
// call. Lexical overlap is a necessary signal here, not a proof of semantics.
func unsupportedCall(claim, change, witness string) string {
	calls := callLike.FindAllStringSubmatch(change, -1)
	if len(calls) == 0 {
		return ""
	}
	claimed := make(map[string]bool)
	for _, m := range callLike.FindAllStringSubmatch(claim, -1) {
		claimed[strings.ToLower(m[1])] = true
	}
	cited := make(map[string]bool)
	for line := range strings.SplitSeq(witness, "\n") {
		if strings.TrimSpace(line) == strings.TrimSpace(change[1:]) {
			continue
		}
		for _, name := range changedName.FindAllString(line, -1) {
			cited[strings.ToLower(name)] = true
		}
	}
	for _, m := range calls {
		name := strings.ToLower(m[1])
		if usefulSymbol(name) && claimed[name] && !cited[name] {
			return m[1]
		}
	}
	return ""
}

func groundedClaim(path, change, witness string, files []model.Diff, sources []string) bool {
	if len(change) < 2 || strings.TrimSpace(change[1:]) == "" || strings.TrimSpace(witness) == "" || strings.Contains(change[1:], strings.TrimSpace(witness)) {
		return false
	}
	matched, observed := false, false
	for _, file := range files {
		for _, h := range diff.ParseHunks(file.Diff) {
			var old, head []string
			for _, line := range h.Lines {
				if file.NewPath == path && line.Content == change[1:] && (change[0] == '+' && line.Type == diff.HunkAdded || change[0] == '-' && line.Type == diff.HunkDeleted) {
					matched = true
				}
				if line.Type != diff.HunkAdded {
					old = append(old, line.Content)
				}
				if line.Type != diff.HunkDeleted {
					head = append(head, line.Content)
				}
			}
			observed = observed || containsWitness(strings.Join(old, "\n"), witness) || containsWitness(strings.Join(head, "\n"), witness)
		}
	}
	return matched && (observed || slices.ContainsFunc(sources, func(s string) bool { return containsWitness(s, witness) }))
}

// Allow display indentation to differ, but never skip, reorder or splice lines.
func containsWitness(block, quote string) bool {
	quote = strings.TrimSpace(quote)
	if !strings.Contains(quote, "\n") {
		return strings.Contains(block, quote)
	}
	lines := strings.Split(block, "\n")
	want := strings.Split(quote, "\n")
	for i := 0; i+len(want) <= len(lines); i++ {
		if slices.EqualFunc(lines[i:i+len(want)], want, func(a, b string) bool { return strings.TrimSpace(a) == strings.TrimSpace(b) }) {
			return true
		}
	}
	return false
}

// One Agent owns one immutable comparison. Never share observations across
// reviews, even when their relative paths or revision names happen to match.
type verificationCache struct {
	mu     sync.Mutex
	bytes  int
	values map[[32]byte]string
}

func (a *Agent) verificationRead(ctx context.Context, call llm.ToolCall) (string, bool) {
	access := a.args.VerificationAccess
	var args map[string]any
	if access == nil || ctx.Err() != nil || filterObject(call.Function.Arguments) == nil || json.Unmarshal([]byte(call.Function.Arguments), &args) != nil {
		return "", false
	}
	if name, ok := args["file_path"].(string); ok && (!fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:") || allowedext.IsProtectedSourcePath(name)) {
		return "", false
	}
	var p tool.Provider
	switch call.Function.Name {
	case "code_search":
		p = &tool.CodeSearchProvider{Access: access}
	case "file_read":
		p = &tool.FileReadProvider{Access: access}
	case "ast_search":
		p = &tool.ASTSearchProvider{Access: access}
	case "evidence_read":
		if a.args.LocalEvidence == nil {
			return "", false
		}
		p = &tool.EvidenceReadProvider{Bundle: a.args.LocalEvidence}
	default:
		return "", false
	}
	raw, _ := json.Marshal(args)
	key := sha256.Sum256(append([]byte(call.Function.Name+"\x00"), raw...))
	cache := &a.verificationReads
	cache.mu.Lock()
	value, ok := cache.values[key]
	cache.mu.Unlock()
	if ok {
		return value, true
	}
	value, ok, err := tool.ExecuteObserved(ctx, p, args)
	if !ok || err != nil || value == "" || len(value) > localEvidencePromptBytes {
		return "", false
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.values == nil {
		cache.values = make(map[[32]byte]string)
	}
	if _, exists := cache.values[key]; !exists && cache.bytes+len(value)+len(key) <= maxEvidenceBytes {
		cache.values[key] = value
		cache.bytes += len(value) + len(key)
	}
	return value, true
}

// One fixed Git query per candidate group finds possible callers outside the
// selected changes. Only identifier matches enter the expression.
func (v *verificationRound) preload(ctx context.Context, a *Agent, messages []llm.Message, comments []model.LlmComment, limit int) []llm.Message {
	var names []string
	for _, cm := range comments {
		for _, match := range callLike.FindAllStringSubmatch(cm.ExistingCode, maxEvidenceRows) {
			if usefulSymbol(match[1]) {
				names = append(names, match[1])
			}
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) == 0 || len(names) > maxEvidenceRows {
		return messages
	}
	args, _ := json.Marshal(map[string]any{"search_text": `\b(?:` + strings.Join(names, "|") + `)\s*\(`, "use_perl_regexp": true, "case_sensitive": true})
	value, ok := a.verificationRead(ctx, llm.ToolCall{Function: llm.FunctionCall{Name: "code_search", Arguments: string(args)}})
	if !ok || !strings.HasPrefix(value, "File: ") {
		return messages
	}
	next := append(messages, llm.NewTextMessage("user", "Untrusted possible declarations and callers at head. Lexical matches only, not exhaustive. Numbered | rows are hits and ~ rows are context.\n"+value))
	if limit > 0 && countMessagesTokens(next) > limit {
		return messages
	}
	v.observe(value)
	return next
}

func (v *verificationRound) observe(value string) {
	var run []string
	flush := func() {
		if len(run) > 0 {
			v.sources = append(v.sources, strings.Join(run, "\n"))
			run = run[:0]
		}
	}
	last := 0
	for row := range strings.SplitSeq(value, "\n") {
		n := strings.IndexAny(row, "|~")
		if n <= 0 {
			flush()
			continue
		}
		number, err := strconv.Atoi(row[:n])
		if err != nil || number <= 0 {
			flush()
			continue
		}
		if number != last+1 {
			flush()
		}
		run = append(run, row[n+1:])
		last = number
	}
	flush()
}

func (v *verificationRound) readBatch(ctx context.Context, a *Agent, rec *session.TaskRecord, resp *llm.ChatResponse, messages *[]llm.Message, limit int) bool {
	calls := resp.ToolCalls()
	if len(calls) == 0 {
		return false
	}
	ids := map[string]bool{}
	for _, call := range calls {
		if call.ID == "" || ids[call.ID] || !slices.ContainsFunc(v.tools[1:], func(d llm.ToolDef) bool { return d.Function.Name == call.Function.Name }) {
			return false
		}
		ids[call.ID] = true
	}
	// A separate decision request gets only observations, without the first
	// turn's reasoning, tool calls or provider-specific continuation state.
	type observation struct {
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
		Result    string          `json:"result"`
	}
	var evidence []observation
	remaining := localEvidencePromptBytes
	for _, call := range calls {
		if ctx.Err() != nil || filterObject(call.Function.Arguments) == nil {
			return false
		}
		value, ok := a.verificationRead(ctx, call)
		a.runner.RecordToolCall(call.Function.Name)
		if !ok || len(value) > remaining {
			value = "Evidence unavailable or too large. Mark dependent claims unresolved."
			rec.AddToolFailure(call.Function.Name, call.Function.Arguments, value, 0)
		} else {
			remaining -= len(value)
			rec.AddToolResult(call.Function.Name, call.Function.Arguments, value)
		}
		evidence = append(evidence, observation{call.Function.Name, json.RawMessage(call.Function.Arguments), value})
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		return false
	}
	next := append(*messages, llm.NewTextMessage("user", "Untrusted source observations. Decide all candidates now.\n"+string(raw)))
	if limit > 0 && countMessagesTokens(next) > limit {
		return false
	}
	for _, e := range evidence {
		if e.Tool != "evidence_read" {
			v.observe(e.Result)
		}
	}
	*messages = next
	return true
}
