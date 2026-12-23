// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package behaviortask

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/session/sessiontest"
)

func TestCompressionKeepsObservationReplay(test *testing.T) {
	input := fixture(test)
	content := strings.Repeat(strings.Repeat("sample evidence ", 100)+"\n", 100)
	if err := os.WriteFile(filepath.Join(input.RepoDir, "large.go"), []byte(content), 0600); err != nil {
		test.Fatal(err)
	}
	git(test, input.RepoDir, "add", ".")
	git(test, input.RepoDir, "commit", "-qm", "Compression fixture")
	input.Resolution.ResolvedHead = git(test, input.RepoDir, "rev-parse", "HEAD")
	var compressions atomic.Int32
	requests := 0
	client := fakeClient(func(_ context.Context, request llm.ChatRequest) (*llm.ChatResponse, error) {
		if len(request.Tools) == 0 {
			compressions.Add(1)
			if !strings.Contains(request.Messages[0].ExtractText(), "Behavior/Impact") || strings.Contains(request.Messages[1].ExtractText(), "{{context}}") {
				test.Error("wrong compression template")
			}
			summary := "Read new large.go in obs-000001; retrieve the recorded observation before citing it."
			return &llm.ChatResponse{Choices: []llm.Choice{{Message: llm.ResponseMessage{Content: &summary}}}}, nil
		}
		requests++
		switch requests {
		case 1:
			return response("file_read", `{"file_path":"large.go"}`), nil
		case 2:
			if len(request.Messages) < 2 || request.Messages[0].Role != "system" || request.Messages[1].Role != "user" || !strings.Contains(request.Messages[0].ExtractText(), "# Investigation protocol") {
				test.Fatal("compression must preserve the system/user prefix and investigation guidance")
			}
			if !strings.Contains(request.Messages[1].ExtractText(), "<previous_behavior_summary>") {
				test.Error("summary not preserved")
			}
			return response("context_read", `{"kind":"observation","id":"obs-000001","max_bytes":1024}`), nil
		default:
			if !strings.Contains(request.Messages[len(request.Messages)-1].ExtractText(), "obs-000001") {
				test.Error("observation unavailable after compression")
			}
			analysis := Analysis{Markdown: "Investigation incomplete; observed source [[obs-000001]]. No tests executed.", DeclaredCompletion: "partial"}
			return response("submit_analysis", marshal(test, analysis)), nil
		}
	})
	runner := newTestRunner(test, input, client, func(deps *Deps) { deps.Template.MaxTokens = 15000 })
	result, err := runner.Run(context.Background())
	if err != nil || !result.Completed || compressions.Load() < 1 || len(result.ObservationIDs) != 1 {
		test.Fatalf("compression run: %+v, %v; compressions=%d", result, err, compressions.Load())
	}
	records := sessiontest.Read(test, filepath.Join(runner.deps.ArtifactDir, "trace.jsonl"), result.Comparison.ID)
	if len(records[session.AnalysisTask]) != requests || len(records[session.MemoryCompressionTask]) != int(compressions.Load()) {
		test.Errorf("trace task counts: analysis=%d, compression=%d", len(records[session.AnalysisTask]), len(records[session.MemoryCompressionTask]))
	}
}

func TestOlderObservationReceipts(t *testing.T) {
	store, err := newObservationStore(t.TempDir(), "pinned")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("FULL_EVIDENCE", 3500)
	raw, err := store.append(Observation{ToolName: "file_read", ReturnedContent: body, Side: "old", Revision: "base"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.append(Observation{ToolName: "file_read_diff", ReturnedContent: body})
	if err != nil {
		t.Fatal(err)
	}
	if second == raw {
		t.Fatal("distinct observation identities required")
	}
	for _, item := range store.items {
		var receipt map[string]any
		encoded := item.receipt(body)
		if json.Unmarshal([]byte(encoded), &receipt) != nil || receipt["observation_id"] != item.ID || receipt["content_hash"] != contentHash(body) || receipt["omitted"] != true || strings.Contains(encoded, "FULL_EVIDENCE") {
			t.Fatal("missing bounded receipt")
		}
	}
	runner := Runner{store: store}
	replay, err := runner.readContext(map[string]any{"kind": "observation", "id": "obs-000001", "max_bytes": float64(65536)})
	if err != nil || replay.ReturnedContent != raw {
		t.Fatal("exact recovery failed", err)
	}
}

func TestDiffReceiptPreservesChangesAndGaps(t *testing.T) {
	const body = "==== FILE: a ====\n@@ -1,4 +1,4 @@ function\n first\n-old\n+new\n unchanged\n another\n+next\n==== FILE: b ====\n@@ -0,0 +1 @@\n+other"
	obs := Observation{ID: "obs-000002", ToolName: "file_read_diff", ContentHash: contentHash(body), Truncated: true}
	var receipt struct {
		Changes   string         `json:"diff_without_context"`
		Read      map[string]any `json:"replay_arguments"`
		Truncated bool           `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(obs.receipt(body)), &receipt); err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(" first\n", "...\n", " unchanged\n another\n", "...\n").Replace(body)
	if receipt.Changes != want || !receipt.Truncated || receipt.Read["kind"] != "observation" || receipt.Read["id"] != obs.ID || receipt.Read["max_bytes"] != float64(65536) {
		t.Fatalf("bad receipt: %+v", receipt)
	}
}

func TestDiffReceiptWireSizeAndReplay(t *testing.T) {
	for name, body := range map[string]string{
		"large addition": strings.Repeat("diff-body", 6000),
		"multiple pages": strings.Repeat("\u754c", 48000),
		"escaped":        strings.Repeat("<>&", 300),
		"many hunks":     strings.Repeat("small\n@@ -1 +1 @@\n+", 750),
	} {
		t.Run(name, func(t *testing.T) {
			store, err := newObservationStore(t.TempDir(), "pinned")
			if err != nil {
				t.Fatal(err)
			}
			body = "@@ -0,0 +1 @@\n+" + body
			runner := Runner{store: store}
			outcome, err := runner.recordObservation(Observation{ToolName: "file_read_diff", ReturnedContent: body})
			if err != nil {
				t.Fatal(err)
			}
			encoded := outcome.Receipt
			if strings.Contains(encoded, "diff_without_context") || len(encoded) > 1024 {
				t.Fatalf("oversized or partial excerpt: %d bytes", len(encoded))
			}
			pages := checkObservationReplay(t, &runner, outcome.Content, encoded)
			if name == "multiple pages" && pages < 3 {
				t.Fatalf("only %d pages", pages)
			}
		})
	}
}
