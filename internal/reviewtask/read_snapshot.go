// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package reviewtask

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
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
	maxBytes int
	entries  []readObservation
	omitted  int
	observed bool
}

func NewReadSnapshot(maxBytes int) *ReadSnapshot { return &ReadSnapshot{maxBytes: maxBytes} }

// Nonempty selectedPaths explicitly opts a review group into completion
// assessments when the runner advertises evidence_read and task_done.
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
	return r.RunMainTask(context.WithValue(ctx, readSnapshotKey{}, reads), messages, taskKey)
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
	if raw != nil && len(encodeReads([]readObservation{entry}, s.omitted)) <= s.maxBytes {
		s.entries = append(s.entries, entry)
	} else {
		s.omitted++
	}
	for len(s.entries) > 0 && len(encodeReads(s.entries, s.omitted)) > s.maxBytes {
		s.remove(0)
		s.omitted++
	}
}

// Context emits only whole observations, newest retained when space is tight.
// Its omission count includes storage overflow and this rendering's exclusions.
func (s *ReadSnapshot) Context(maxBytes int) string {
	if s == nil || !s.observed || maxBytes <= 0 {
		return ""
	}
	for start := 0; start <= len(s.entries); start++ {
		raw := encodeReads(s.entries[start:], s.omitted+start)
		if len(raw) <= maxBytes {
			return string(raw)
		}
	}
	return ""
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
