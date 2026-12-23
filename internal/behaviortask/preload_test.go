// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package behaviortask

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/tool"
)

func TestAnalysisPreloadsCitableAuthorizedDiffBeforeFirstRequest(t *testing.T) {
	for _, mode := range []string{"range", "commit"} {
		t.Run(mode, func(t *testing.T) {
			input := fixture(t)
			input.Mode = mode
			input.Diffs = append(input.Diffs, model.Diff{OldPath: "excluded.go", NewPath: "excluded.go", Diff: "+EXCLUDED_SUPPLIED_SENTINEL"},
				model.Diff{OldPath: ".env", NewPath: ".env", Diff: "+SECRET_SUPPLIED_SENTINEL"})
			var runner *Runner
			var first Observation
			calls := 0
			client := fakeClient(func(_ context.Context, request llm.ChatRequest) (*llm.ChatResponse, error) {
				calls++
				last := request.Messages[len(request.Messages)-1]
				body := last.ExtractText()
				if last.Role != "user" || len(runner.store.items) != 1 || len(request.Tools) == 0 {
					t.Fatal("first request must carry an already-persisted observation without a fabricated tool call")
				}
				if err := json.Unmarshal([]byte(body[strings.Index(body, "{"):]), &first); err != nil {
					t.Fatal(err)
				}
				if first.ID != "obs-000001" || first.ToolName != "file_read_diff" || first.Side != "" || first.Revision != "" || first.Truncated || first.ErrorClass != "" {
					t.Fatalf("unexpected preload: %+v", first)
				}
				if strings.Contains(first.ReturnedContent, "SUPPLIED_SENTINEL") || !strings.Contains(first.ReturnedContent, "-old value") || !strings.Contains(first.ReturnedContent, "+new value") {
					t.Fatal("preload lost authorized changes or included excluded source")
				}
				paths := []string{}
				for _, p := range first.Arguments["path_array"].([]any) {
					paths = append(paths, p.(string))
				}
				if !slices.IsSorted(paths) || len(first.Locations) == 0 || first.ComparisonID != runner.code.comparison.ID {
					t.Fatal("unstable ordering or missing native locations/binding")
				}
				return response("submit_analysis", marshal(t, Analysis{Markdown: "Changed source was inspected [[obs-000001]]. No tests executed.", DeclaredCompletion: "partial"})), nil
			})
			runner = newTestRunner(t, input, client, func(d *Deps) { d.LocalEvidence = localEvidenceFixture(t, input) })
			result, err := runner.Run(t.Context())
			if err != nil || !result.Completed || calls != 1 || !slices.Equal(result.CitedObservationIDs, []string{"obs-000001"}) || !slices.Equal(result.ObservationIDs, []string{"obs-000001"}) {
				t.Fatalf("result=%+v err=%v calls=%d", result, err, calls)
			}
		})
	}
}

func TestAnalysisPreloadFallbackAndPersistenceFailure(t *testing.T) {
	for _, scenario := range []string{"nil", "unavailable", "oversized", "workspace", "budget", "error", "persist"} {
		t.Run(scenario, func(t *testing.T) {
			input := fixture(t)
			runner := newTestRunner(t, input, nil, func(d *Deps) {
				if scenario != "nil" {
					d.LocalEvidence = localEvidenceFixture(t, input)
				}
			})
			messages, err := runner.messages()
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "unavailable":
				delete(runner.schemas, "file_read_diff")
			case "oversized":
				changed := runner.code.diffs["main.go"]
				changed.Diff = strings.Repeat("huge diff", 1<<20)
				runner.code.diffs["main.go"] = changed
			case "workspace":
				runner.code.comparison.Mode = "workspace"
			case "budget":
				runner.toolTokens = runner.deps.Template.MaxTokens
			case "error":
				registry := tool.NewRegistry()
				registry.Register(tool.NewFileReadDiff(tool.NewDiffMap(map[string]string{})))
				registry.Freeze()
				runner.code.registry = registry
			case "persist":
				if err := os.Remove(runner.store.path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(runner.store.path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			got, err := runner.preloadDiffs(t.Context(), messages)
			if scenario == "persist" {
				if err == nil {
					t.Fatal("observation persistence failure was hidden")
				}
				return
			}
			if err != nil || len(got) != len(messages) || len(runner.store.items) != 0 {
				t.Fatalf("fallback changed the prompt or persisted invisible evidence: %v", err)
			}
		})
	}
}
