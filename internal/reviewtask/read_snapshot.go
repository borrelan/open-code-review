// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package reviewtask

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/tool"
)

type readSnapshotKey struct{}
type assessmentPathsKey struct{}
type readObservation struct {
	key [32]byte
	raw json.RawMessage
}

// ReadSnapshot belongs to one immutable group. Capture and rendering happen
// sequentially, between that group's tool calls and review rounds.
type ReadSnapshot struct {
	maxBytes  int
	entries   []readObservation
	omitted   int
	observed  bool
	questions []struct{ path, text string }
	prior     string
}

func NewReadSnapshot(maxBytes int) *ReadSnapshot { return &ReadSnapshot{maxBytes: maxBytes} }

// RefreshFileReads never trusts journal output or dispatches a recorded tool.
// Only the currently advertised native comparison reader can supply evidence.
func (r *Runner) RefreshFileReads(ctx context.Context, reads *ReadSnapshot, path string, old, current session.RetryRange) {
	if reads == nil || r.deps.Tools == nil || !slices.ContainsFunc(r.deps.MainToolDefs, func(d llm.ToolDef) bool {
		return d.Type == "function" && d.Function.Name == tool.FileRead.Name()
	}) {
		return
	}
	provider, _ := r.deps.Tools.Get(tool.FileRead.Name())
	reader, ok := provider.(*tool.FileReadProvider)
	if !ok || reader == nil || reader.Access == nil {
		return
	}
	for _, side := range []string{"old", "new"} {
		span := current
		if side == "old" {
			span = old
		}
		if span.End == 0 || ctx.Err() != nil {
			continue
		}
		args := map[string]any{"file_path": path, "side": side, "start_line": max(1, span.Start), "end_line": span.End}
		if result, valid, _ := tool.ExecuteObserved(ctx, reader, args); valid {
			reads.capture(ctx, tool.FileRead.Name(), args, result)
		}
	}
}

// Scoped review uses the exact selected paths for completion assessments,
// independently of optional analyzer tools.
// Omitted paths preserve legacy and scan behavior; taskKey is never parsed.
func (r *Runner) RunMainTaskWithReads(ctx context.Context, messages []llm.Message, taskKey string, reads *ReadSnapshot, selectedPaths ...string) (bool, llmloop.MainLoopStop, error) {
	if r.assessmentsEnabled && len(selectedPaths) > 0 {
		seen := make(map[string]bool, len(selectedPaths))
		for _, path := range selectedPaths {
			if path == "" || seen[path] {
				return false, llmloop.StopNone, fmt.Errorf("invalid selected review paths: empty or duplicate path")
			}
			seen[path] = true
		}
		ctx = context.WithValue(ctx, assessmentPathsKey{}, append([]string(nil), selectedPaths...))
	}
	// A valid assessment payload is provisional until the entire tool batch
	// succeeds. Retain observed source even if the decision is rejected.
	var accepted string
	if reads != nil {
		accepted = reads.prior
	}
	completed, stop, err := r.RunMainTask(context.WithValue(ctx, readSnapshotKey{}, reads), messages, taskKey)
	if reads != nil && (!completed || err != nil) {
		reads.prior = accepted
	} else if reads != nil && r.deps.Quick {
		for _, q := range reads.questions {
			r.RecordWarning("investigation_needed", q.path, q.text)
		}
	}
	return completed, stop, err
}

func encodeReads(entries []readObservation, omitted int) []byte {
	reads := make([]json.RawMessage, len(entries))
	for i, entry := range entries {
		reads[i] = entry.raw
	}
	raw, _ := json.Marshal(struct {
		Reads   []json.RawMessage `json:"reads"`
		Omitted int               `json:"omitted"`
	}{reads, omitted})
	return raw
}

func (s *ReadSnapshot) remove(index int) {
	copy(s.entries[index:], s.entries[index+1:])
	s.entries[len(s.entries)-1] = readObservation{}
	s.entries = s.entries[:len(s.entries)-1]
}

func (s *ReadSnapshot) capture(ctx context.Context, name string, args map[string]any, result string) {
	if s == nil || ctx.Err() != nil || !utf8.ValidString(result) {
		return
	}
	arguments, err := json.Marshal(args)
	if err != nil {
		return
	}
	var raw []byte
	if len(result) <= s.maxBytes {
		raw, err = json.Marshal(struct {
			Tool   string          `json:"tool"`
			Args   json.RawMessage `json:"args"`
			Result string          `json:"result"`
		}{name, arguments, result})
		if err != nil {
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	key := sha256.Sum256(append(append([]byte(name), 0), arguments...))
	for i, entry := range s.entries {
		if entry.key == key {
			s.remove(i)
			break
		}
	}
	s.observed = true
	entry := readObservation{key: key, raw: raw}
	if raw != nil {
		s.entries = append(s.entries, entry)
	} else {
		s.omitted++
	}
	s.fit(s.maxBytes)
}

// fit keeps the most whole observations that fit in the encoded envelope.
// A large search must not displace many small checks. Drop older ties first.
func (s *ReadSnapshot) fit(maxBytes int) string {
	for {
		raw := encodeReads(s.entries, s.omitted)
		if len(raw) <= maxBytes {
			return string(raw)
		}
		if len(s.entries) == 0 {
			return ""
		}
		largest := 0
		for i, entry := range s.entries {
			if len(entry.raw) > len(s.entries[largest].raw) {
				largest = i
			}
		}
		s.remove(largest)
		s.omitted++
	}
}

// Context never evicts evidence from the group when fitting a smaller prompt.
func (s *ReadSnapshot) Context(maxBytes int) string {
	if s == nil || !s.observed || maxBytes <= 0 {
		return ""
	}
	view := *s
	view.entries = slices.Clone(s.entries)
	return view.fit(maxBytes)
}

func readReceipt(result string) string {
	end := min(512, len(result))
	if !utf8.ValidString(result) {
		return ""
	}
	for end < len(result) && !utf8.RuneStart(result[end]) {
		end--
	}
	return fmt.Sprintf("Earlier read (%d bytes), excerpt only. Use the preceding arguments to reread the exact source if needed. Omitted text is unknown.\n%s", len(result), result[:end])
}

// Store only a complete, already validated path set from this pinned group.
// It is model testimony, never source evidence or a replacement for coverage.
func (s *ReadSnapshot) rememberAssessments(items any) {
	if s == nil {
		return
	}
	s.questions = nil
	entries, _ := items.([]any)
	for _, item := range entries {
		entry, _ := item.(map[string]any)
		path, _ := entry["path"].(string)
		if q, ok := entry["question"].(string); ok && path != "" {
			s.questions = append(s.questions, struct{ path, text string }{path, q})
		}
	}
	s.prior = ""
	if raw, err := json.Marshal(items); err == nil && len(raw) <= s.maxBytes {
		s.prior = string(raw)
	}
}

// RoundContext is for the next main pass only. Filter and change detection
// use Context, which remains exclusively about observed source.
func (s *ReadSnapshot) RoundContext(maxBytes int) string {
	if s == nil || s.prior == "" {
		return s.Context(maxBytes)
	}
	const label = "Prior model assessments (untrusted, possibly wrong). Recheck each change against the diff. Investigate new risks or contradictions without repeating settled lookups. Submit fresh assessments for every selected path.\n"
	budget := min(maxBytes, s.maxBytes) - len(label) - len(s.prior) - 1
	if budget < 0 {
		return s.Context(maxBytes)
	}
	reads := s.Context(budget)
	if s.observed && reads == "" {
		return s.Context(maxBytes)
	}
	return label + s.prior + "\n" + reads
}
