// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package behaviortask

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
)

func TestPreparedReplaySmoke(test *testing.T) {
	root := os.Getenv("OCR_BEHAVIOR_REPLAY")
	if root == "" {
		test.Skip("set OCR_BEHAVIOR_REPLAY to a verified handoff replay directory")
	}
	home := test.TempDir()
	test.Setenv("HOME", home)
	test.Setenv("USERPROFILE", home)
	for _, caseID := range []string{"pr-1894", "pr-1882", "pr-1531"} {
		test.Run(caseID, func(test *testing.T) {
			var captured struct {
				CaseID     string `json:"case_id"`
				Background string `json:"background"`
				Comparison struct {
					Old  string `json:"old_sha"`
					Head string `json:"head_sha"`
				} `json:"comparison"`
				Views struct {
					New string `json:"new"`
				} `json:"views"`
			}
			data, err := os.ReadFile(filepath.Join(root, caseID, "input.json"))
			if err != nil {
				test.Fatal(err)
			}
			if err := json.Unmarshal(data, &captured); err != nil {
				test.Fatal(err)
			}
			if captured.CaseID != caseID {
				test.Fatal("case identity mismatch")
			}
			patch, err := os.ReadFile(filepath.Join(root, caseID, "comparison.diff"))
			if err != nil {
				test.Fatal(err)
			}
			changes, err := diff.ParseDiffText(context.Background(), string(patch), captured.Views.New, captured.Comparison.Head, nil)
			if err != nil {
				test.Fatal(err)
			}
			input := Input{RepoDir: captured.Views.New, Mode: "range", Resolution: diff.InputResolution{ResolvedBase: captured.Comparison.Old, ResolvedHead: captured.Comparison.Head}, Diffs: changes, Contexts: []Context{{ID: "background", Kind: "background", Source: "input.json", Content: captured.Background}}}
			var runner *Runner
			requests := 0
			client := fakeClient(func(context.Context, llm.ChatRequest) (*llm.ChatResponse, error) {
				requests++
				if requests == 1 {
					paths := []string{}
					for filePath := range runner.code.diffs {
						paths = append(paths, filePath)
					}
					sort.Strings(paths)
					return response("file_read_diff", marshal(test, map[string]any{"path_array": paths})), nil
				}
				analysis := Analysis{Markdown: "Engineering replay of [[obs-000001]] only; no model quality evaluation or repository code execution.", DeclaredCompletion: "partial"}
				return response("submit_analysis", marshal(test, analysis)), nil
			})
			runner = newTestRunner(test, input, client, func(deps *Deps) { deps.Model = "fixture-client-not-a-quality-evaluation" })
			result, err := runner.Run(context.Background())
			if err != nil || !result.Completed || result.Analysis.DeclaredCompletion != "partial" || len(result.ObservationIDs) != 1 || len(result.Errors) != 0 {
				test.Fatalf("replay %s: %+v, %v", caseID, result, err)
			}
			if len(runner.store.items[0].Locations) == 0 {
				test.Fatal("no recorded diff evidence")
			}
			test.Logf("engineering replay %s old=%s head=%s changes=%d observed_ranges=%d; quality NOT evaluated", caseID, result.Comparison.Old, result.Comparison.Head, len(result.Scope), len(runner.store.items[0].Locations))
		})
	}
}

// Exercise the full journal path in ordinary test runs, including observations
// that must stay visible. Never ship a contributor's private source in fixtures.
func TestObservationJournalReplay(t *testing.T) {
	store, err := newObservationStore(t.TempDir(), "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	large := strings.Repeat("evidence\n", 9000)
	for _, obs := range []Observation{
		{ToolName: "file_read_diff", ReturnedContent: "@@ -0,0 +1 @@\n+" + large},
		{ToolName: "file_read", ReturnedContent: large, Side: "old", Revision: "base"},
		{ToolName: "code_search", ReturnedContent: large, Truncated: true, Continuation: "81000"},
		{ToolName: "file_find", ReturnedContent: "small"},
		{ToolName: "context_read", ReturnedContent: large},
		{ToolName: "file_read", ErrorClass: "tool_error", ReturnedContent: large},
	} {
		if _, err := store.append(obs); err != nil {
			t.Fatal(err)
		}
	}
	replayObservationJournal(t, store.path)
}

func TestRetainedObservationJournal(t *testing.T) {
	path := os.Getenv("OCR_OBSERVATION_REPLAY")
	if path == "" {
		t.Skip("set OCR_OBSERVATION_REPLAY to a retained observations.jsonl")
	}
	replayObservationJournal(t, path)
}

func replayObservationJournal(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	runner := Runner{loop: &llmloop.Runner{}}
	var original, projected, count, pages, largest int
	for {
		var record json.RawMessage
		if err := dec.Decode(&record); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("invalid observation at index %d", count)
		}
		var obs Observation
		if json.Unmarshal(record, &obs) != nil || obs.ComparisonID == "" || obs.ContentHash != contentHash(obs.ReturnedContent) {
			t.Fatalf("invalid provenance at index %d", count)
		}
		if runner.store == nil {
			runner.store, err = newObservationStore(t.TempDir(), obs.ComparisonID)
			if err != nil {
				t.Fatal(err)
			}
		}
		outcome, err := runner.recordObservation(obs)
		raw, receipt := outcome.Content, outcome.Receipt
		if err != nil || raw != string(record) {
			t.Fatalf("journal mismatch at index %d", count)
		}
		original += len(raw)
		count++
		eligible := len(raw) > inlineObservationBytes && obs.ErrorClass == "" && obs.ToolName != "context_read"
		if eligible != (receipt != "") {
			t.Fatalf("wrong compaction eligibility at index %d", count-1)
		}
		if !eligible {
			projected += len(raw)
			continue
		}

		largest = max(largest, len(receipt))
		projected += min(len(raw), len(receipt))
		pages += checkObservationReplay(t, &runner, raw, receipt)
	}
	if count == 0 || pages == 0 {
		t.Fatal("no replayable observations")
	}
	t.Logf("observations=%d pages=%d original=%d projected=%d largest_receipt=%d", count, pages, original, projected, largest)
	if largest > inlineObservationBytes {
		t.Fatal("oversized receipt")
	}
}

func checkObservationReplay(t *testing.T, runner *Runner, raw, encoded string) int {
	t.Helper()
	var receipt struct {
		Args map[string]any `json:"replay_arguments"`
		ID   string         `json:"observation_id"`
		Hash string         `json:"content_hash"`
	}
	var original Observation
	if json.Unmarshal([]byte(raw), &original) != nil || json.Unmarshal([]byte(encoded), &receipt) != nil {
		t.Fatal("invalid observation encoding")
	}
	if receipt.ID != original.ID || receipt.Hash != original.ContentHash || receipt.Args["id"] != original.ID || receipt.Args["kind"] != "observation" {
		t.Fatal("invalid observation receipt")
	}
	var replay strings.Builder
	for pages := 1; ; pages++ {
		page, err := runner.readContext(receipt.Args)
		if err != nil || len(page.ReturnedContent) == 0 {
			t.Fatal("missing replay page")
		}
		replay.WriteString(page.ReturnedContent)
		if !page.Truncated {
			if replay.String() != raw {
				t.Fatal("inexact replay")
			}
			return pages
		}
		if page.Continuation != strconv.Itoa(replay.Len()) || replay.Len() >= len(raw) {
			t.Fatal("invalid continuation")
		}
		receipt.Args["cursor"] = float64(replay.Len())
	}
}
