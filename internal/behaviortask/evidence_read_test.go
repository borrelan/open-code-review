// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package behaviortask

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/evidence"
)

func localEvidenceFixture(test *testing.T, input Input) *evidence.Bundle {
	test.Helper()
	bundle, err := evidence.New(input.Resolution.ResolvedBase, input.Resolution.ResolvedHead, []evidence.Check{{ID: "lint", Tool: "fixture", Category: "types", Scope: "repository", Status: "unavailable", ReportSHA256: strings.Repeat("a", 64), Findings: []evidence.Finding{{RuleID: "A", Path: "main.go", StartLine: 1, EndLine: 1, Level: "warning", Message: "CAPTURED_LEAD"}}}})
	if err != nil {
		test.Fatal(err)
	}
	content := "Captured decision\n"
	hash := sha256.Sum256([]byte(content))
	bundle.Documents = []evidence.Document{{Path: "docs/decision.md", Revision: bundle.BaseSHA, SHA256: hex.EncodeToString(hash[:]), Content: content}}
	return bundle
}

func TestEvidenceReadAnalysisBinding(test *testing.T) {
	input := fixture(test)
	bundle := localEvidenceFixture(test, input)
	runner := newTestRunner(test, input, nil, func(deps *Deps) { deps.LocalEvidence = bundle })
	if _, ok := runner.schemas["evidence_read"]; !ok {
		test.Fatal("captured evidence tool was not advertised")
	}
	for _, args := range []map[string]any{{"check_id": "lint"}, {"check_id": "lint", "finding_index": 0}, {"document_path": "docs/decision.md", "start_line": 1, "end_line": 1}, {"catalog": true, "offset": 0, "limit": 16}} {
		outcome, err := runner.dispatch(test.Context(), "evidence_read", marshal(test, args))
		if err != nil {
			test.Fatal(err)
		}
		var got Observation
		if err := json.Unmarshal([]byte(outcome.Content), &got); err != nil {
			test.Fatal(err)
		}
		if got.ErrorClass != "" || got.SourceKind != "local_evidence" || got.Side != "" || got.Revision != "" || len(got.Locations) != 0 || got.ID == "" {
			test.Fatalf("evidence misrepresented as source proof: %+v", got)
		}
		if args["finding_index"] == nil && args["check_id"] != nil && !strings.Contains(got.ReturnedContent, `"status":"unavailable"`) {
			test.Fatal("execution status was lost")
		}
	}
	for _, raw := range []string{`{}`, `{"check_id":"lint","finding_index":0.5}`, `{"check_id":"lint","side":"old"}`, `{"document_path":"docs/decision.md","start_line":0,"end_line":1}`, `{"catalog":"true"}`, `{"catalog":true,"offset":0.5}`, `{"catalog":true,"limit":33}`} {
		if _, err := runner.dispatch(test.Context(), "evidence_read", raw); err == nil {
			test.Fatalf("invalid evidence schema accepted: %s", raw)
		}
	}
	for _, raw := range []string{`{"check_id":"lint","document_path":"docs/decision.md"}`, `{"catalog":false}`, `{"catalog":true,"check_id":"lint"}`, `{"catalog":true,"finding_index":-1}`, `{"check_id":"lint","offset":0}`} {
		outcome, err := runner.dispatch(test.Context(), "evidence_read", raw)
		if err != nil {
			test.Fatalf("valid-schema request did not reach native mode admission: %v", err)
		}
		var got Observation
		if err := json.Unmarshal([]byte(outcome.Content), &got); err != nil {
			test.Fatal(err)
		}
		if got.ErrorClass != "tool_error" || !strings.HasPrefix(got.ReturnedContent, "Error:") {
			test.Fatalf("conflicting native mode was not refused: %+v", got)
		}
	}
}

func TestEvidenceReadAnalysisAvailabilityAndAuthorization(test *testing.T) {
	input := fixture(test)
	without := newTestRunner(test, input, nil, nil)
	if _, exists := without.schemas["evidence_read"]; exists {
		test.Fatal("nil evidence advertised")
	}
	if _, exists := without.code.registry.Get("evidence_read"); exists {
		test.Fatal("nil evidence registered")
	}
	for _, blocked := range []string{"excluded.go", ".docker/config.json", ".git-credentials", ".aws/credentials"} {
		bundle := localEvidenceFixture(test, input)
		bundle.Checks[0].Findings[0].Related = []evidence.Location{{Path: blocked, StartLine: 1, EndLine: 1}}
		runner := newTestRunner(test, input, nil, func(deps *Deps) { deps.LocalEvidence = bundle })
		outcome, err := runner.dispatch(test.Context(), "evidence_read", `{"check_id":"lint","finding_index":0}`)
		if err != nil {
			test.Fatal(err)
		}
		var got Observation
		if err := json.Unmarshal([]byte(outcome.Content), &got); err != nil {
			test.Fatal(err)
		}
		if got.ErrorClass == "" || strings.Contains(got.ReturnedContent, "CAPTURED_LEAD") || strings.Contains(got.ReturnedContent, blocked) {
			test.Fatalf("related-path authorization bypass: %+v", got)
		}
	}
	bundle := localEvidenceFixture(test, input)
	bundle.Documents[0].Path = "excluded.go"
	runner := newTestRunner(test, input, nil, func(deps *Deps) { deps.LocalEvidence = bundle })
	outcome, err := runner.dispatch(test.Context(), "evidence_read", `{"document_path":"excluded.go","start_line":1,"end_line":1}`)
	if err != nil || strings.Contains(outcome.Content, "Captured decision") {
		test.Fatalf("document authorization bypass: %s %v", outcome.Content, err)
	}
}

func TestEvidenceReadAnalysisImportedDetailsAreOperatorOnly(test *testing.T) {
	input := fixture(test)
	bundle := localEvidenceFixture(test, input)
	bundle.Checks[0].Status = "failed"
	bundle.Checks[0].Details = "UNLOCATED_EXCLUDED_SENTINEL excluded.go"
	raw, err := json.Marshal(bundle)
	if err != nil {
		test.Fatal(err)
	}
	imported, err := evidence.Load(strings.NewReader(string(raw)))
	if err != nil {
		test.Fatal(err)
	}
	runner := newTestRunner(test, input, nil, func(deps *Deps) { deps.LocalEvidence = imported })
	for _, args := range []map[string]any{{"check_id": "lint"}, {"check_id": "lint", "finding_index": 0}, {"catalog": true}} {
		outcome, err := runner.dispatch(test.Context(), "evidence_read", marshal(test, args))
		if err != nil {
			test.Fatal(err)
		}
		var got Observation
		if err := json.Unmarshal([]byte(outcome.Content), &got); err != nil {
			test.Fatal(err)
		}
		if got.ErrorClass != "" || strings.Contains(outcome.Content, "UNLOCATED_EXCLUDED_SENTINEL") || strings.Contains(outcome.Content, "excluded.go") {
			test.Fatalf("imported details leaked through Analysis: %+v", got)
		}
		if args["check_id"] != nil && args["finding_index"] == nil && !strings.Contains(got.ReturnedContent, `"status":"failed"`) {
			test.Fatal("failed source check was relabeled")
		}
	}
	if imported.Checks[0].Status != "failed" || imported.Checks[0].Details == "" {
		test.Fatal("operator evidence mutated")
	}
}
