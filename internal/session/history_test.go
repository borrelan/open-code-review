// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/alibaba/open-code-review/internal/llm"
	anthropic "github.com/anthropics/anthropic-sdk-go"
)

func TestNew(t *testing.T) {
	sh := New("/tmp/repo", "main", "gpt-4", SessionOptions{
		ReviewMode: ReviewModeWorkspace,
		DiffFrom:   "a",
		DiffTo:     "b",
		DiffCommit: "c",
	})
	if sh == nil {
		t.Fatal("New returned nil")
	}
	if sh.SessionID == "" {
		t.Error("SessionID should not be empty")
	}
	if sh.RepoDir != "/tmp/repo" {
		t.Errorf("RepoDir = %q", sh.RepoDir)
	}
	if sh.GitBranch != "main" {
		t.Errorf("GitBranch = %q", sh.GitBranch)
	}
	if sh.Model != "gpt-4" {
		t.Errorf("Model = %q", sh.Model)
	}
	if sh.ReviewMode != ReviewModeWorkspace {
		t.Errorf("ReviewMode = %q", sh.ReviewMode)
	}
	if sh.DiffFrom != "a" || sh.DiffTo != "b" || sh.DiffCommit != "c" {
		t.Errorf("Diff fields mismatch")
	}
	if sh.StartTime.IsZero() {
		t.Error("StartTime should be set")
	}
	if sh.FileSessions == nil {
		t.Error("FileSessions map should be initialized")
	}
}

func TestGetOrCreateFileSession(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})

	fs1 := sh.GetOrCreateFileSession("main.go")
	if fs1 == nil {
		t.Fatal("nil FileSession")
	}
	if fs1.FilePath != "main.go" {
		t.Errorf("FilePath = %q", fs1.FilePath)
	}

	fs2 := sh.GetOrCreateFileSession("main.go")
	if fs1 != fs2 {
		t.Error("expected same FileSession instance on second call")
	}

	fs3 := sh.GetOrCreateFileSession("other.go")
	if fs3 == fs1 {
		t.Error("different paths should yield different sessions")
	}
}

func TestFinalizeFilesReviewedUsesManifestSelectedPaths(t *testing.T) {
	setTestHome(t, t.TempDir())
	repoDir := t.TempDir()
	sh := New(repoDir, "main", "model", SessionOptions{Operation: "review"})
	sh.SetFinalManifest(&RunManifest{
		SchemaVersion: ManifestSchemaVersion,
		Coverage: Coverage{Selected: []CoverageItem{
			{ItemID: "a", Path: "a.go"},
			{ItemID: "b", Path: "b.go"},
			{ItemID: "c", Path: "c.go"},
		}},
	})

	// c.go deliberately has no FileSession: the manifest, not the conversation
	// scope registry, is authoritative for the selected file list.
	for _, key := range []string{"__grouping__", "a.go,b.go", "a.go", "b.go"} {
		sh.GetOrCreateFileSession(key)
	}
	if err := sh.Finalize(); err != nil {
		t.Fatal(err)
	}

	records := readJSONLRecords(t, sessionJSONLPath(t, repoDir, sh.SessionID))
	var got []string
	for _, rec := range records {
		if rec["type"] != "session_end" {
			continue
		}
		for _, raw := range rec["files_reviewed"].([]any) {
			got = append(got, raw.(string))
		}
	}
	sort.Strings(got)
	want := []string{"a.go", "b.go", "c.go"}
	if len(got) != len(want) {
		t.Fatalf("files_reviewed = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("files_reviewed = %v, want %v", got, want)
		}
	}
}

func TestAppendTaskRecord(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")

	msgs := []llm.Message{llm.NewTextMessage("user", "hello")}
	rec := fs.AppendTaskRecord(MainTask, msgs)
	if rec == nil {
		t.Fatal("nil TaskRecord")
	}
	if rec.Type != MainTask {
		t.Errorf("Type = %v", rec.Type)
	}
	if rec.RequestNo != 1 {
		t.Errorf("RequestNo = %d, want 1", rec.RequestNo)
	}

	rec2 := fs.AppendTaskRecord(MainTask, msgs)
	if rec2.RequestNo != 2 {
		t.Errorf("second RequestNo = %d, want 2", rec2.RequestNo)
	}

	rec3 := fs.AppendTaskRecord(PlanTask, msgs)
	if rec3.RequestNo != 1 {
		t.Errorf("PlanTask RequestNo = %d, want 1 (separate counter)", rec3.RequestNo)
	}
}

func TestAppendTaskRecord_DefensiveCopy(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")

	msgs := []llm.Message{llm.NewTextMessage("user", "original")}
	fs.AppendTaskRecord(MainTask, msgs)
	msgs[0] = llm.NewTextMessage("user", "mutated")

	request := historyEvent(t, sh, "llm_request")
	if request["messages"].([]any)[0].(map[string]any)["content"] != "original" {
		t.Error("AppendTaskRecord should store a copy of messages")
	}
}

// Historical replay state must remain lossless in the authoritative journal.
func TestAppendTaskRecord_CopiesNativeAndReasoningContent(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")

	native := llm.NativeTurn{Family: "anthropic-messages", Payload: anthropic.MessageParam{
		Content: []anthropic.ContentBlockParamUnion{anthropic.NewThinkingBlock("sig-copy", "thinking")},
	}}
	msgs := []llm.Message{
		llm.NewTextMessage("user", "hi"),
		llm.NewToolCallMessage("", nil, native, "reasoning text"),
	}
	fs.AppendTaskRecord(MainTask, msgs)
	request := historyEvent(t, sh, "llm_request")
	got := request["messages"].([]any)[1].(map[string]any)
	if got["reasoning_content"] != "reasoning text" {
		t.Fatalf("request reasoning lost: %v", got)
	}
	np := got["native_payload"].(map[string]any)
	if np["family"] != "anthropic-messages" {
		t.Fatalf("native family lost: %v", np)
	}
	payload, err := json.Marshal(np["payload"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(payload, []byte(`"signature":"sig-copy"`)) {
		t.Fatalf("native signature lost: %s", payload)
	}
}

func TestSetResponse(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, []llm.Message{llm.NewTextMessage("user", "hi")})

	content := "response text"
	resp := &llm.ChatResponse{
		Choices: []llm.Choice{{
			Message: llm.ResponseMessage{
				Content:          &content,
				ReasoningContent: "because the diff touches auth code",
			},
		}},
		Model: "gpt-4",
		Usage: &llm.UsageInfo{
			PromptTokens:     100,
			CompletionTokens: 50,
		},
	}

	rec.SetResponse(resp, 2*time.Second)

	response := historyEvent(t, sh, "llm_response")
	if response["content"] != "response text" || response["reasoning_content"] != "because the diff touches auth code" || response["model"] != "gpt-4" {
		t.Fatalf("response projection lost data: %v", response)
	}
	usage := response["usage"].(map[string]any)
	if usage["prompt_tokens"] != float64(100) || usage["completion_tokens"] != float64(50) {
		t.Fatalf("usage=%v", usage)
	}
	if response["duration_ms"] != float64(2000) {
		t.Fatalf("duration=%v", response["duration_ms"])
	}
}

func TestPendingRequestUsageAndRelease(t *testing.T) {
	for _, outcome := range []string{"response", "error", "empty"} {
		t.Run(outcome, func(t *testing.T) {
			setTestHome(t, t.TempDir())
			history := New(t.TempDir(), "main", "synthetic", SessionOptions{})
			messages := []llm.Message{llm.NewTextMessage("user", "original prompt"), llm.NewToolCallMessage("", []llm.ToolCall{{ID: "c", Function: llm.FunctionCall{Name: "read", Arguments: `{"path":"a.go"}`}}}, llm.NativeTurn{Family: "openai-chat-completions", Payload: llm.ReasoningPayload("opaque reasoning")}, "readable reasoning")}
			wantPrompt := 0
			for _, message := range messages {
				wantPrompt += llm.CountTokens(message.ExtractText()) + message.EstimatedTokens()
			}
			record := history.GetOrCreateFileSession("a.go").AppendTaskRecord(MainTask, messages)
			messages[0] = llm.NewTextMessage("user", "caller replaced its slice")
			content := "answer"
			switch outcome {
			case "response":
				record.SetResponse(&llm.ChatResponse{Choices: []llm.Choice{{Message: llm.ResponseMessage{Content: &content}}}}, time.Second)
			case "error":
				record.SetError(errors.New("deadline"), time.Second)
			case "empty":
				record.SetResponse(nil, time.Second)
			}
			if record.requestMessages != nil {
				t.Fatal("finished handle retained pending request")
			}
			if outcome == "response" {
				usage := historyEvent(t, history, "llm_response")["usage"].(map[string]any)
				if usage["prompt_tokens"] != float64(wantPrompt) || usage["completion_tokens"] != float64(llm.CountTokens(content)) {
					t.Fatalf("fallback usage changed: %v", usage)
				}
			} else if historyEvent(t, history, "llm_error")["request_no"] != float64(1) || history.LLMFailures() != 1 {
				t.Fatal("failure identity/counter changed")
			}
		})
	}
}

// TestSetResponse_PersistsReasoningContent guards the audit-transcript gap
// raised in review: the raw per-turn llm_response record must carry the
// model's reasoning text, not just Content/ToolCalls/Usage — otherwise a
// human auditing session.jsonl has no way to see why the model did what it
// did on a turn that produced no visible text.
func TestSetResponse_PersistsReasoningContent(t *testing.T) {
	setTestHome(t, t.TempDir())
	repoDir := t.TempDir()
	sh := New(repoDir, "main", "test-model", SessionOptions{ReviewMode: ReviewModeWorkspace})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, []llm.Message{llm.NewTextMessage("user", "hi")})

	content := ""
	resp := &llm.ChatResponse{
		Choices: []llm.Choice{{
			Message: llm.ResponseMessage{
				Content:          &content,
				ReasoningContent: "auditable reasoning text",
			},
		}},
		Model: "test-model",
	}
	rec.SetResponse(resp, time.Second)
	sh.Finalize()

	records := readJSONLRecords(t, sessionJSONLPath(t, repoDir, sh.SessionID))
	var found bool
	for _, r := range records {
		if r["type"] != "llm_response" {
			continue
		}
		found = true
		if r["reasoning_content"] != "auditable reasoning text" {
			t.Errorf("reasoning_content = %v, want %q", r["reasoning_content"], "auditable reasoning text")
		}
	}
	if !found {
		t.Fatal("no llm_response record found in session JSONL")
	}
}

// TestSetResponse_PersistsNativePayload guards the training-reflow gap raised
// in review: the llm_response record must carry the opaque replay payload
// (e.g. an Anthropic thinking block's signature), not just the plain-text
// ReasoningContent projection — otherwise a session exported for training
// cannot reconstruct a request that replays byte for byte.
func TestSetResponse_PersistsNativePayload(t *testing.T) {
	setTestHome(t, t.TempDir())
	repoDir := t.TempDir()
	sh := New(repoDir, "main", "test-model", SessionOptions{ReviewMode: ReviewModeWorkspace})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, []llm.Message{llm.NewTextMessage("user", "hi")})

	native := llm.NativeTurn{
		Family: "anthropic-messages",
		Payload: anthropic.MessageParam{
			Role: anthropic.MessageParamRoleAssistant,
			Content: []anthropic.ContentBlockParamUnion{
				anthropic.NewThinkingBlock("sig-abc-123", "let me think this through"),
			},
		},
	}
	resp := &llm.ChatResponse{
		Choices: []llm.Choice{{
			Message: llm.ResponseMessage{Native: native},
		}},
		Model: "test-model",
	}
	rec.SetResponse(resp, time.Second)
	sh.Finalize()

	records := readJSONLRecords(t, sessionJSONLPath(t, repoDir, sh.SessionID))
	var found bool
	for _, r := range records {
		if r["type"] != "llm_response" {
			continue
		}
		found = true
		np, ok := r["native_payload"].(map[string]any)
		if !ok {
			t.Fatalf("native_payload missing or wrong shape: %v", r["native_payload"])
		}
		if np["family"] != "anthropic-messages" {
			t.Errorf("native_payload.family = %v, want anthropic-messages", np["family"])
		}
		payload, err := json.Marshal(np["payload"])
		if err != nil {
			t.Fatalf("marshal native_payload.payload: %v", err)
		}
		if !bytes.Contains(payload, []byte(`"signature":"sig-abc-123"`)) {
			t.Errorf("thinking signature not preserved verbatim in native_payload: %s", payload)
		}
	}
	if !found {
		t.Fatal("no llm_response record found in session JSONL")
	}
}

// TestSetResponse_OmitsNativePayloadWhenAbsent guards the other half of the
// same contract: an ordinary turn with nothing to replay beyond
// Content/ToolCalls must not grow a native_payload key at all.
func TestSetResponse_OmitsNativePayloadWhenAbsent(t *testing.T) {
	setTestHome(t, t.TempDir())
	repoDir := t.TempDir()
	sh := New(repoDir, "main", "test-model", SessionOptions{ReviewMode: ReviewModeWorkspace})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, []llm.Message{llm.NewTextMessage("user", "hi")})

	content := "plain text answer"
	resp := &llm.ChatResponse{
		Choices: []llm.Choice{{Message: llm.ResponseMessage{Content: &content}}},
		Model:   "test-model",
	}
	rec.SetResponse(resp, time.Second)
	sh.Finalize()

	records := readJSONLRecords(t, sessionJSONLPath(t, repoDir, sh.SessionID))
	var found bool
	for _, r := range records {
		if r["type"] != "llm_response" {
			continue
		}
		found = true
		if _, ok := r["native_payload"]; ok {
			t.Errorf("native_payload should be omitted for a turn with no replay state, got %v", r["native_payload"])
		}
	}
	if !found {
		t.Fatal("no llm_response record found in session JSONL")
	}
}

// TestAppendTaskRecord_PersistsToolCallsAndNativePayload guards
// copyMessagesForJSON: the llm_request record's messages must be a
// self-contained, replayable projection of what was actually sent — including
// tool_calls (previously dropped) and, for an assistant history turn carrying
// replay state, its native_payload with fields like a thinking signature
// intact.
func TestAppendTaskRecord_PersistsToolCallsAndNativePayload(t *testing.T) {
	setTestHome(t, t.TempDir())
	repoDir := t.TempDir()
	sh := New(repoDir, "main", "test-model", SessionOptions{ReviewMode: ReviewModeWorkspace})
	fs := sh.GetOrCreateFileSession("file.go")

	native := llm.NativeTurn{
		Family: "anthropic-messages",
		Payload: anthropic.MessageParam{
			Role: anthropic.MessageParamRoleAssistant,
			Content: []anthropic.ContentBlockParamUnion{
				anthropic.NewThinkingBlock("sig-xyz", "thinking"),
			},
		},
	}
	toolCalls := []llm.ToolCall{{ID: "call_1", Type: "function", Function: llm.FunctionCall{Name: "code_comment", Arguments: "{}"}}}
	msgs := []llm.Message{
		llm.NewTextMessage("user", "hi"),
		llm.NewToolCallMessage("", toolCalls, native, "thinking text"),
	}
	fs.AppendTaskRecord(MainTask, msgs)
	sh.Finalize()

	records := readJSONLRecords(t, sessionJSONLPath(t, repoDir, sh.SessionID))
	var found bool
	for _, r := range records {
		if r["type"] != "llm_request" {
			continue
		}
		found = true
		reqMsgs, ok := r["messages"].([]any)
		if !ok || len(reqMsgs) != 2 {
			t.Fatalf("messages = %v", r["messages"])
		}
		assistantMsg, ok := reqMsgs[1].(map[string]any)
		if !ok {
			t.Fatalf("assistant message shape: %v", reqMsgs[1])
		}
		if _, ok := assistantMsg["tool_calls"]; !ok {
			t.Errorf("tool_calls missing from persisted request message: %v", assistantMsg)
		}
		np, ok := assistantMsg["native_payload"].(map[string]any)
		if !ok {
			t.Fatalf("native_payload missing from persisted request message: %v", assistantMsg)
		}
		payload, err := json.Marshal(np["payload"])
		if err != nil {
			t.Fatalf("marshal native_payload.payload: %v", err)
		}
		if !bytes.Contains(payload, []byte(`"signature":"sig-xyz"`)) {
			t.Errorf("thinking signature not preserved in request message: %s", payload)
		}
	}
	if !found {
		t.Fatal("no llm_request record found in session JSONL")
	}
}

func TestSetResponse_EmptyResponse(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, []llm.Message{llm.NewTextMessage("user", "hi")})

	rec.SetResponse(nil, time.Second)
	if rec.Error == "" {
		t.Error("expected error for nil response")
	}
}

func TestSetError(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, []llm.Message{llm.NewTextMessage("user", "hi")})

	rec.SetError(errors.New("timeout"), 5*time.Second)

	if rec.Error != "timeout" {
		t.Errorf("Error = %q, want %q", rec.Error, "timeout")
	}
	if rec.Duration != 5*time.Second {
		t.Errorf("Duration = %v", rec.Duration)
	}
}

func TestLLMFailures(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	if sh.LLMFailures() != 0 {
		t.Errorf("initial failures = %d", sh.LLMFailures())
	}

	fs := sh.GetOrCreateFileSession("a.go")
	rec := fs.AppendTaskRecord(MainTask, nil)
	rec.SetError(errors.New("fail1"), time.Second)

	rec2 := fs.AppendTaskRecord(MainTask, nil)
	rec2.SetError(errors.New("fail2"), time.Second)

	if sh.LLMFailures() != 2 {
		t.Errorf("failures = %d, want 2", sh.LLMFailures())
	}
}

func TestAddToolResult(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, nil)

	rec.AddToolResult("file_read", `{"path":"main.go"}`, "package main")

	result := historyEvent(t, sh, "tool_call")
	if result["tool_name"] != "file_read" || result["arguments"] != `{"path":"main.go"}` || result["result"] != "package main" || result["ok"] != true {
		t.Fatalf("tool result=%v", result)
	}
}

func TestAddToolFailure(t *testing.T) {
	setTestHome(t, t.TempDir())
	repoDir := t.TempDir()
	sh := New(repoDir, "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, nil)

	rec.AddToolFailure("code_search", `{"search_text":"needle"}`, "git grep failed", 25*time.Millisecond)

	if err := sh.Finalize(); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	records := readJSONLRecords(t, sessionJSONLPath(t, repoDir, sh.SessionID))
	var persisted map[string]any
	for _, record := range records {
		if record["type"] == "tool_call" {
			persisted = record
			break
		}
	}
	if persisted == nil {
		t.Fatal("failed tool call was not persisted")
	}
	if persisted["tool_name"] != "code_search" || persisted["result"] != "git grep failed" {
		t.Fatalf("failure result=%v", persisted)
	}
	if ok, _ := persisted["ok"].(bool); ok {
		t.Errorf("persisted failure has ok=true: %+v", persisted)
	}
	if got, _ := persisted["arguments"].(string); got != `{"search_text":"needle"}` {
		t.Errorf("persisted arguments = %q, want raw tool arguments", got)
	}
	if got := int64(persisted["duration_ms"].(float64)); got != 25 {
		t.Errorf("persisted duration_ms = %d, want 25", got)
	}
}

// Exported sessions need the same opaque replay metadata as native requests.
func TestAppendTaskRecord_PersistsToolCallExtraContent(t *testing.T) {
	setTestHome(t, t.TempDir())
	repoDir := t.TempDir()
	sh := New(repoDir, "main", "test-model", SessionOptions{ReviewMode: ReviewModeWorkspace})
	fs := sh.GetOrCreateFileSession("file.go")

	toolCalls := []llm.ToolCall{{
		ID:           "call_1",
		Type:         "function",
		Function:     llm.FunctionCall{Name: "file_read", Arguments: "{}"},
		ExtraContent: json.RawMessage(`{"google":{"thought_signature":"sig-abc-123"}}`),
	}}
	msgs := []llm.Message{
		llm.NewTextMessage("user", "hi"),
		llm.NewToolCallMessage("", toolCalls, llm.NativeTurn{}, ""),
	}
	fs.AppendTaskRecord(MainTask, msgs)
	sh.Finalize()

	records := readJSONLRecords(t, sessionJSONLPath(t, repoDir, sh.SessionID))
	var found bool
	for _, r := range records {
		if r["type"] != "llm_request" {
			continue
		}
		found = true
		payload, err := json.Marshal(r["messages"])
		if err != nil {
			t.Fatalf("marshal request messages: %v", err)
		}
		if !bytes.Contains(payload, []byte(`"thought_signature":"sig-abc-123"`)) {
			t.Errorf("extra_content not preserved in llm_request messages: %s", payload)
		}
	}
	if !found {
		t.Fatal("no llm_request record found in session JSONL")
	}
}

// TestSetResponse_PersistsToolCallExtraContent guards the response half: the
// llm_response record must carry the metadata that produced it, even when no
// later request is ever made.
func TestSetResponse_PersistsToolCallExtraContent(t *testing.T) {
	setTestHome(t, t.TempDir())
	repoDir := t.TempDir()
	sh := New(repoDir, "main", "test-model", SessionOptions{ReviewMode: ReviewModeWorkspace})
	fs := sh.GetOrCreateFileSession("file.go")
	rec := fs.AppendTaskRecord(MainTask, []llm.Message{llm.NewTextMessage("user", "hi")})

	resp := &llm.ChatResponse{
		Choices: []llm.Choice{{
			Message: llm.ResponseMessage{
				Role: "assistant",
				ToolCalls: []llm.ToolCall{{
					ID:           "call_1",
					Type:         "function",
					Function:     llm.FunctionCall{Name: "file_read", Arguments: "{}"},
					ExtraContent: json.RawMessage(`{"google":{"thought_signature":"sig-abc-123"}}`),
				}},
			},
		}},
		Model: "test-model",
	}
	rec.SetResponse(resp, time.Second)
	sh.Finalize()

	records := readJSONLRecords(t, sessionJSONLPath(t, repoDir, sh.SessionID))
	var found bool
	for _, r := range records {
		if r["type"] != "llm_response" {
			continue
		}
		found = true
		payload, err := json.Marshal(r["tool_calls"])
		if err != nil {
			t.Fatalf("marshal response tool_calls: %v", err)
		}
		if !bytes.Contains(payload, []byte(`"thought_signature":"sig-abc-123"`)) {
			t.Errorf("extra_content not preserved in llm_response tool_calls: %s", payload)
		}
	}
	if !found {
		t.Fatal("no llm_response record found in session JSONL")
	}
}

// TestAppendTaskRecord_CopiesToolCallExtraContent guards copyMessages' deep-copy
// contract for the one tool-call field that is a byte slice: a plain element
// copy aliases the caller's bytes, so a later mutation would rewrite the stored
// signature and replay a value the provider never sent.
func TestAppendTaskRecord_CopiesToolCallExtraContent(t *testing.T) {
	sh := New("/tmp/repo", "main", "model", SessionOptions{})
	fs := sh.GetOrCreateFileSession("file.go")

	extra := json.RawMessage(`{"google":{"thought_signature":"sig-a"}}`)
	toolCalls := []llm.ToolCall{{
		ID:           "call_1",
		Type:         "function",
		Function:     llm.FunctionCall{Name: "file_read", Arguments: "{}"},
		ExtraContent: extra,
	}}
	fs.AppendTaskRecord(MainTask, []llm.Message{
		llm.NewToolCallMessage("", toolCalls, llm.NativeTurn{}, ""),
	})

	copy(extra, json.RawMessage(`{"google":{"thought_signature":"sig-b"}}`))

	request := historyEvent(t, sh, "llm_request")
	message := request["messages"].([]any)[0].(map[string]any)
	call := message["tool_calls"].([]any)[0].(map[string]any)
	got, err := json.Marshal(call["extra_content"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("sig-a")) {
		t.Errorf("AppendTaskRecord should store a copy of ExtraContent, got %s", got)
	}
}

// TestToolCallsForJSON_KeepsFieldOrder guards the llm_request byte format. A map
// projection sorts its keys, which would silently reorder every tool call in
// every record; the projection must serialize exactly as []llm.ToolCall did
// before extra_content existed, and append extra_content only when present.
func TestToolCallsForJSON_KeepsFieldOrder(t *testing.T) {
	tc := llm.ToolCall{ID: "call_1", Type: "function", Function: llm.FunctionCall{Name: "file_read", Arguments: "{}"}}

	// ExtraContent is json:"-", so marshaling ToolCall is the pre-change format.
	want, err := json.Marshal([]llm.ToolCall{tc})
	if err != nil {
		t.Fatalf("marshal reference: %v", err)
	}
	got, err := json.Marshal(toolCallsForJSON([]llm.ToolCall{tc}))
	if err != nil {
		t.Fatalf("marshal projection: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("tool call without extra_content changed on the wire:\n got  %s\n want %s", got, want)
	}

	tc.ExtraContent = json.RawMessage(`{"google":{"thought_signature":"sig"}}`)
	got, err = json.Marshal(toolCallsForJSON([]llm.ToolCall{tc}))
	if err != nil {
		t.Fatalf("marshal projection with extra_content: %v", err)
	}
	const wantWith = `[{"id":"call_1","type":"function","function":{"name":"file_read","arguments":"{}"},"extra_content":{"google":{"thought_signature":"sig"}}}]`
	if string(got) != wantWith {
		t.Errorf("extra_content not appended after the existing fields:\n got  %s\n want %s", got, wantWith)
	}
}

// historyEvent reads only the small synthetic journal owned by this test.
func historyEvent(t *testing.T, history *SessionHistory, kind string) map[string]any {
	t.Helper()
	if err := history.Finalize(); err != nil {
		t.Fatal(err)
	}
	for _, event := range readJSONLRecords(t, sessionJSONLPath(t, history.RepoDir, history.SessionID)) {
		if event["type"] == kind {
			return event
		}
	}
	t.Fatalf("no %s event", kind)
	return nil
}
