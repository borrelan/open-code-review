// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alibaba/open-code-review/internal/llm"
)

func retainedHeap() uint64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

// Every round owns fresh backing storage. Reusing a literal or one conversation
// would hide historical retention behind shared string/native payloads.
func lifetimeRound(fs *FileSession, round int) {
	text := fmt.Sprintf("request-%04d:%s", round, strings.Repeat("source ", 2048))
	reasoning := fmt.Sprintf("reason-%04d:%s", round, strings.Repeat("think ", 2048))
	extra, _ := json.Marshal(map[string]string{"signature": fmt.Sprintf("extra-%04d:%s", round, strings.Repeat("x", 16384))})
	calls := []llm.ToolCall{{ID: fmt.Sprint(round), Type: "function", Function: llm.FunctionCall{Name: "read", Arguments: "{}"}, ExtraContent: extra}}
	messages := []llm.Message{llm.NewTextMessage("user", text), llm.NewToolCallMessage("", calls, llm.NativeTurn{Family: "openai-chat-completions", Payload: llm.ReasoningPayload(reasoning)}, reasoning)}
	record := fs.AppendTaskRecord(MainTask, messages)
	if round%4 == 0 {
		record.SetError(errors.New(fmt.Sprintf("deadline-%04d:%s", round, strings.Repeat("e", 16384))), time.Second)
		return
	}
	content := fmt.Sprintf("response-%04d:%s", round, strings.Repeat("answer ", 2048))
	response := &llm.ChatResponse{Model: "synthetic", Choices: []llm.Choice{{Message: llm.ResponseMessage{Content: &content, ReasoningContent: reasoning, Native: messages[1].Native, ToolCalls: calls}}}, Usage: &llm.UsageInfo{PromptTokens: 7, CompletionTokens: 3}}
	if round%32 == 1 {
		response.Usage = nil
	}
	record.SetResponse(response, time.Second)
	// Tool results are recorded after the request payload has been released.
	record.AddToolResult("read", "{}", fmt.Sprintf("tool-%04d:%s", round, strings.Repeat("result ", 2048)))
}

func TestSessionPayloadLifetime(t *testing.T) {
	setTestHome(t, t.TempDir())
	repo := t.TempDir()
	history := New(repo, "main", "synthetic", SessionOptions{})
	t.Cleanup(func() { CloseWithoutFinalize(history) })
	fs := history.GetOrCreateFileSession("fixed.go")
	llm.CountTokens("warm tokenizer before measuring retained memory")
	for round := 0; round < 16; round++ {
		lifetimeRound(fs, round)
	}
	small := retainedHeap()
	for round := 16; round < 272; round++ {
		lifetimeRound(fs, round)
	}
	large := retainedHeap()
	runtime.KeepAlive(history)
	const allowance = uint64(4 << 20)
	t.Logf("retained heap: small=%d large=%d growth=%d allowance=%d", small, large, int64(large)-int64(small), allowance)
	if large > small+allowance {
		t.Fatalf("completed requests retained payloads: small=%d large=%d", small, large)
	}
	if history.LLMFailures() != 68 {
		t.Fatalf("failure count=%d, want 68", history.LLMFailures())
	}
	if err := history.Finalize(); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(sessionJSONLPath(t, repo, history.SessionID))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	counts := map[string]int{}
	for {
		var event struct {
			Type      string `json:"type"`
			RequestNo int    `json:"request_no"`
			Messages  []struct {
				Reasoning string          `json:"reasoning_content"`
				Native    json.RawMessage `json:"native_payload"`
				ToolCalls []struct {
					Extra json.RawMessage `json:"extra_content"`
				} `json:"tool_calls"`
			} `json:"messages"`
			Content string `json:"content"`
			Result  string `json:"result"`
		}
		if err := decoder.Decode(&event); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		counts[event.Type]++
		if event.Type == "llm_request" {
			if event.RequestNo != counts[event.Type] {
				t.Fatalf("request identity=%d, want %d", event.RequestNo, counts[event.Type])
			}
			round := event.RequestNo - 1
			if len(event.Messages) != 2 || !strings.HasPrefix(event.Messages[1].Reasoning, fmt.Sprintf("reason-%04d:", round)) || !strings.Contains(string(event.Messages[1].Native), fmt.Sprintf("reason-%04d:", round)) || len(event.Messages[1].ToolCalls) != 1 || !strings.Contains(string(event.Messages[1].ToolCalls[0].Extra), fmt.Sprintf("extra-%04d:", round)) {
				t.Fatalf("request %d lost replay payloads", event.RequestNo)
			}
		}
		if event.Type == "llm_response" && !strings.HasPrefix(event.Content, "response-") {
			t.Fatal("response payload lost")
		}
		if event.Type == "tool_call" && !strings.HasPrefix(event.Result, "tool-") {
			t.Fatal("late tool result lost")
		}
	}
	for kind, want := range map[string]int{"llm_request": 272, "llm_response": 204, "llm_error": 68, "tool_call": 204, "session_end": 1} {
		if counts[kind] != want {
			t.Errorf("%s=%d, want %d", kind, counts[kind], want)
		}
	}
}

func TestSessionConcurrentRequestLifetime(t *testing.T) {
	setTestHome(t, t.TempDir())
	history := New(t.TempDir(), "main", "synthetic", SessionOptions{})
	t.Cleanup(func() { CloseWithoutFinalize(history) })
	fs := history.GetOrCreateFileSession("shared.go")
	const workers = 8
	ready := make(chan int, workers)
	release := make(chan struct{})
	var done sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		done.Add(1)
		go func(worker int) {
			defer done.Done()
			record := fs.AppendTaskRecord(MainTask, []llm.Message{llm.NewTextMessage("user", fmt.Sprintf("active-%d:%s", worker, strings.Repeat("x", 256<<10)))})
			ready <- record.RequestNo
			<-release
			record.SetResponse(&llm.ChatResponse{Choices: []llm.Choice{{}}, Usage: &llm.UsageInfo{PromptTokens: 1}}, time.Second)
			record.AddToolResult("late", "{}", "completed")
		}(worker)
	}
	identities := map[int]bool{}
	for range workers {
		identities[<-ready] = true
	}
	active := retainedHeap()
	close(release)
	done.Wait()
	finished := retainedHeap()
	runtime.KeepAlive(history)
	if len(identities) != workers {
		t.Fatalf("duplicate request identities: %v", identities)
	}
	for number := 1; number <= workers; number++ {
		if !identities[number] {
			t.Fatalf("missing request %d", number)
		}
	}
	t.Logf("concurrent retained heap: active=%d finished=%d", active, finished)
	if finished+(1<<20) >= active {
		t.Fatalf("active request payloads not released: active=%d finished=%d", active, finished)
	}
	if err := history.Finalize(); err != nil {
		t.Fatal(err)
	}
}
