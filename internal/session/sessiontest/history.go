// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package sessiontest projects small synthetic journals for caller contract
// tests. No production consumer imports this package or retains this history.
package sessiontest

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/session"
)

// TaskRecord is the historical fixture shape, reconstructed only by tests.
type TaskRecord struct {
	Type            session.TaskType
	RequestNo       int
	RequestMessages []llm.Message
	Response        *ResponseRecord
	ToolResults     []ToolResultRecord
	Duration        time.Duration
	Error           string
}

type ResponseRecord struct {
	Content          string
	ToolCalls        []llm.ToolCall
	Model            string
	Usage            *session.TokenUsage
	ReasoningContent string
	Native           llm.NativeTurn
}

type ToolResultRecord struct {
	ToolName  string
	Arguments string
	Result    string
	OK        bool
	Duration  time.Duration
}

func NewRecord(t testing.TB, path string) (*session.SessionHistory, *session.TaskRecord) {
	t.Helper()
	history := session.New(t.TempDir(), "main", "synthetic", session.SessionOptions{})
	t.Cleanup(func() { session.CloseWithoutFinalize(history) })
	return history, history.GetOrCreateFileSession(path).AppendTaskRecord(session.MainTask, nil)
}

// Records finishes the synthetic session before inspecting buffered events.
func Records(t testing.TB, history *session.SessionHistory, key string) map[session.TaskType][]*TaskRecord {
	t.Helper()
	if err := history.Finalize(); err != nil {
		t.Fatal(err)
	}
	path, err := session.SessionFilePath(history.RepoDir, history.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	return Read(t, path, key)
}

// Read requires sequential requests per file/task: response events carry no
// request identity. Ambiguous concurrent journals are rejected, not guessed.
func Read(t testing.TB, path, key string) map[session.TaskType][]*TaskRecord {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	records, err := readJournal(file, key)
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func readJournal(reader io.Reader, key string) (map[session.TaskType][]*TaskRecord, error) {
	records := make(map[session.TaskType][]*TaskRecord)
	pending := make(map[session.TaskType]bool)
	decoder := json.NewDecoder(reader)
	for {
		var event struct {
			Type      string             `json:"type"`
			FilePath  string             `json:"filePath"`
			TaskType  session.TaskType   `json:"taskType"`
			RequestNo int                `json:"request_no"`
			Messages  []llm.Message      `json:"messages"`
			Content   string             `json:"content"`
			Reasoning string             `json:"reasoning_content"`
			Model     string             `json:"model"`
			Usage     session.TokenUsage `json:"usage"`
			ToolCalls []struct {
				ID        string          `json:"id"`
				Name      string          `json:"name"`
				Arguments string          `json:"arguments"`
				Extra     json.RawMessage `json:"extra_content"`
			} `json:"tool_calls"`
			Native *struct {
				Family  string `json:"family"`
				Payload any    `json:"payload"`
			} `json:"native_payload"`
			Error     string `json:"error"`
			Duration  int64  `json:"duration_ms"`
			ToolName  string `json:"tool_name"`
			Arguments string `json:"arguments"`
			Result    string `json:"result"`
			OK        bool   `json:"ok"`
		}
		if err := decoder.Decode(&event); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		if event.FilePath != key {
			continue
		}
		if event.Type == "llm_request" {
			tasks := records[event.TaskType]
			if event.RequestNo < 1 || len(tasks) > 0 && event.RequestNo <= tasks[len(tasks)-1].RequestNo {
				return nil, fmt.Errorf("duplicate or invalid request identity for %s", event.TaskType)
			}
			if pending[event.TaskType] {
				return nil, fmt.Errorf("ambiguous interleaved requests for %s: responses have no request identity", event.TaskType)
			}
			pending[event.TaskType] = true
			records[event.TaskType] = append(records[event.TaskType], &TaskRecord{Type: event.TaskType, RequestNo: event.RequestNo, RequestMessages: event.Messages})
			continue
		}
		if event.Type != "llm_response" && event.Type != "llm_error" && event.Type != "tool_call" {
			continue
		}
		tasks := records[event.TaskType]
		if len(tasks) == 0 {
			return nil, fmt.Errorf("%s without request for %s", event.Type, event.TaskType)
		}
		record := tasks[len(tasks)-1]
		if event.Type != "tool_call" {
			if !pending[event.TaskType] {
				return nil, fmt.Errorf("duplicate terminal event for %s", event.TaskType)
			}
			delete(pending, event.TaskType)
		}
		switch event.Type {
		case "llm_response":
			response := &ResponseRecord{Content: event.Content, Model: event.Model, Usage: &event.Usage, ReasoningContent: event.Reasoning}
			for _, call := range event.ToolCalls {
				response.ToolCalls = append(response.ToolCalls, llm.ToolCall{ID: call.ID, Type: "function", Function: llm.FunctionCall{Name: call.Name, Arguments: call.Arguments}, ExtraContent: call.Extra})
			}
			if event.Native != nil {
				response.Native = llm.NativeTurn{Family: event.Native.Family, Payload: event.Native.Payload}
			}
			record.Response = response
			record.Duration = time.Duration(event.Duration) * time.Millisecond
		case "llm_error":
			if event.RequestNo != record.RequestNo {
				return nil, fmt.Errorf("error request identity=%d, want %d", event.RequestNo, record.RequestNo)
			}
			record.Error = event.Error
			record.Duration = time.Duration(event.Duration) * time.Millisecond
		case "tool_call":
			record.ToolResults = append(record.ToolResults, ToolResultRecord{ToolName: event.ToolName, Arguments: event.Arguments, Result: event.Result, OK: event.OK, Duration: time.Duration(event.Duration) * time.Millisecond})
		}
	}
	return records, nil
}
