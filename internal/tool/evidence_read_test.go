// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package tool

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/evidence"
)

func TestEvidenceReadCatalogPagination(t *testing.T) {
	bundle := readEvidenceFixture(t)
	bundle.Checks = nil
	for index := 0; index < 40; index++ {
		bundle.Checks = append(bundle.Checks, evidence.Check{ID: fmt.Sprintf("check-%02d", index), Tool: "fixture", Summary: "SUMMARY_PRIVATE_DETAIL", Status: "unknown", ReportSHA256: strings.Repeat("c", 64), Findings: []evidence.Finding{{RuleID: "A", Path: "main.go", StartLine: 1, EndLine: 1, Level: "note", Message: "FINDING_PRIVATE_DETAIL"}}})
	}
	provider := &EvidenceReadProvider{Bundle: bundle}
	seen := make(map[string]bool)
	offset := 0
	for offset < 41 {
		got, err := provider.Execute(t.Context(), map[string]any{"catalog": true, "offset": offset, "limit": 16})
		if err != nil || len(got) > 65536 || !json.Valid([]byte(got)) {
			t.Fatalf("catalog page: %q %v", got, err)
		}
		var page struct {
			Items  []map[string]json.RawMessage `json:"items"`
			Total  int                          `json:"total"`
			Offset int                          `json:"offset"`
			Next   *int                         `json:"next_offset"`
		}
		if err := json.Unmarshal([]byte(got), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != 41 || page.Offset != offset {
			t.Fatalf("incorrect page coordinates: %s", got)
		}
		for _, forbidden := range []string{"SUMMARY_PRIVATE_DETAIL", "FINDING_PRIVATE_DETAIL", "First captured line", "Second captured line"} {
			if strings.Contains(got, forbidden) {
				t.Fatalf("catalog exposed details: %s", got)
			}
		}
		if len(page.Items) < 1 || len(page.Items) > 16 {
			t.Fatalf("catalog page count exceeds request: %s", got)
		}
		for _, item := range page.Items {
			for _, forbidden := range []string{"findings", "content", "summary", "details"} {
				if _, exists := item[forbidden]; exists {
					t.Fatalf("catalog item exposed %s: %s", forbidden, got)
				}
			}
		}
		for index := 0; index < 40; index++ {
			id := fmt.Sprintf("check-%02d", index)
			if strings.Contains(got, `"`+id+`"`) {
				if seen[id] {
					t.Fatalf("catalog repeated %s", id)
				}
				seen[id] = true
			}
		}
		if offset+16 >= page.Total {
			if page.Next != nil && *page.Next < page.Total {
				t.Fatalf("terminal page repeats data: %s", got)
			}
			break
		}
		if page.Next == nil || *page.Next != offset+16 {
			t.Fatalf("catalog continuation missing: %s", got)
		}
		offset = *page.Next
	}
	if len(seen) != 40 {
		t.Fatalf("catalog lost check identities: %d of 40", len(seen))
	}
	first, err := provider.Execute(t.Context(), map[string]any{"catalog": true})
	explicit, explicitErr := provider.Execute(t.Context(), map[string]any{"catalog": true, "offset": 0, "limit": 16})
	if err != nil || explicitErr != nil || first != explicit {
		t.Fatalf("default catalog page differs: %v %v", err, explicitErr)
	}
}

func TestEvidenceReadCatalogModeAdmission(t *testing.T) {
	provider := &EvidenceReadProvider{Bundle: readEvidenceFixture(t)}
	for _, args := range []map[string]any{
		{}, {"catalog": false}, {"catalog": "true"}, {"catalog": nil},
		{"catalog": true, "check_id": "lint"}, {"catalog": true, "document_path": "docs/guide.md"},
		{"catalog": true, "finding_index": -1}, {"catalog": true, "start_line": 1}, {"catalog": true, "end_line": 1},
		{"catalog": true, "offset": -1}, {"catalog": true, "offset": 0.5}, {"catalog": true, "offset": true},
		{"catalog": true, "limit": 0}, {"catalog": true, "limit": 33}, {"catalog": true, "limit": 1.5},
		{"check_id": "lint", "catalog": false}, {"check_id": "lint", "offset": 0}, {"check_id": "lint", "limit": 16},
	} {
		if got, err := provider.Execute(t.Context(), args); err == nil || got != "" {
			t.Fatalf("catalog admission accepted %v: %q %v", args, got, err)
		}
	}
}

func TestEvidenceReadCatalogAuthorization(t *testing.T) {
	bundle := readEvidenceFixture(t)
	bundle.Documents[0].Path = "excluded.md"
	provider := &EvidenceReadProvider{Bundle: bundle, AllowPath: func(path string) bool { return path != "excluded.md" && path != "related.go" }}
	got, err := provider.Execute(t.Context(), map[string]any{"catalog": true})
	if err != nil || strings.Contains(got, "excluded.md") || strings.Contains(got, "related.go") || strings.Contains(got, "TYPE_SENTINEL") {
		t.Fatalf("catalog authorization: %q %v", got, err)
	}
	if !strings.Contains(got, `"lint"`) || !strings.Contains(got, "excluded") {
		t.Fatalf("catalog lost identity or exclusion accounting: %s", got)
	}
	if bundle.Documents[0].Path != "excluded.md" || len(bundle.Checks[0].Findings[0].Related) != 1 {
		t.Fatal("catalog mutated original bundle")
	}
	if got, err := provider.Execute(t.Context(), map[string]any{"check_id": "lint", "finding_index": 0}); err == nil || got != "" {
		t.Fatalf("catalog projection weakened indexed-read authorization: %q %v", got, err)
	}
}

func readEvidenceFixture(t *testing.T) *evidence.Bundle {
	t.Helper()
	bundle, err := evidence.New(strings.Repeat("a", 40), strings.Repeat("b", 40), []evidence.Check{{ID: "lint", Category: "types", Scope: "selected_files", Summary: "Captured type check", Tool: "fixture", Status: "failed", ReportSHA256: strings.Repeat("c", 64), Findings: []evidence.Finding{{RuleID: "A", Path: "main.go", StartLine: 2, EndLine: 3, Level: "error", Message: "TYPE_SENTINEL", Related: []evidence.Location{{Path: "related.go", StartLine: 4, EndLine: 4}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	content := "First captured line\nSecond captured line\n"
	hash := sha256.Sum256([]byte(content))
	bundle.Documents = []evidence.Document{{Path: "docs/guide.md", Revision: bundle.BaseSHA, SHA256: hex.EncodeToString(hash[:]), Content: content}}
	return bundle
}

func TestEvidenceReadImportedDetailsAreOperatorOnly(t *testing.T) {
	const sentinel = "UNLOCATED_EXCLUDED_SENTINEL excluded.go"
	bundle := readEvidenceFixture(t)
	bundle.Checks[0].Details = strings.Repeat("\t", 16000) + sentinel
	for index := 0; index < 10; index++ {
		finding := bundle.Checks[0].Findings[0]
		finding.StartLine = index + 10
		finding.EndLine = index + 10
		finding.Message = strings.Repeat("x", 4000)
		bundle.Checks[0].Findings = append(bundle.Checks[0].Findings, finding)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := evidence.Load(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	operator, err := imported.Read("lint", -1, "", 0, 0, evidence.MaxBytes)
	if err != nil || !strings.Contains(operator, sentinel) || len(operator) <= 65536 {
		t.Fatalf("operator control did not retain oversized details: bytes=%d %v", len(operator), err)
	}
	for _, allow := range []func(string) bool{nil, func(path string) bool { return path != "excluded.go" }} {
		provider := &EvidenceReadProvider{Bundle: imported, AllowPath: allow}
		for _, args := range []map[string]any{{"check_id": "lint"}, {"check_id": "lint", "finding_index": 0}, {"catalog": true}} {
			got, err := provider.Execute(t.Context(), args)
			if err != nil || len(got) > 65536 || strings.Contains(got, sentinel) {
				t.Fatalf("operator details escaped to model: %q %v", got, err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(got), &fields); err != nil {
				t.Fatal(err)
			}
			if _, exists := fields["details"]; exists {
				t.Fatalf("model response retained top-level operator details: %s", got)
			}
			if args["check_id"] != nil && args["finding_index"] == nil {
				var check evidence.Check
				if err := json.Unmarshal([]byte(got), &check); err != nil {
					t.Fatal(err)
				}
				if check.Status != "failed" || check.ReportSHA256 != imported.Checks[0].ReportSHA256 || check.ID != "lint" || len(check.Findings) != len(imported.Checks[0].Findings) || check.Findings[0].Message != "TYPE_SENTINEL" {
					t.Fatalf("structured check claims changed: %+v", check)
				}
			}
		}
		got, err := provider.Execute(t.Context(), map[string]any{"check_id": "lint", "finding_index": 0})
		want, wantErr := imported.Read("lint", 0, "", 0, 0, 65536)
		if err != nil || wantErr != nil || got != want {
			t.Fatal("sanitizing whole records shifted finding identity")
		}
	}
	if imported.Checks[0].Status != "failed" || !strings.Contains(imported.Checks[0].Details, sentinel) {
		t.Fatal("model view mutated the captured operator artifact")
	}
}

func TestEvidenceReadSelections(t *testing.T) {
	bundle := readEvidenceFixture(t)
	provider := &EvidenceReadProvider{Bundle: bundle}
	if provider.Tool() != EvidenceRead || !IsReserved("evidence_read") || OfName("evidence_read") != EvidenceRead {
		t.Fatal("evidence_read must be a reserved native tool")
	}
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"check_id": "lint"}, `"status":"failed"`},
		{map[string]any{"check_id": "lint", "finding_index": float64(0)}, "TYPE_SENTINEL"},
		{map[string]any{"document_path": "docs/guide.md", "start_line": 1, "end_line": 1}, "First captured line"},
	} {
		got, err := provider.Execute(t.Context(), tc.args)
		if err != nil || !json.Valid([]byte(got)) || !strings.Contains(got, tc.want) || len(got) > 65536 {
			t.Fatalf("read %v: %q %v", tc.args, got, err)
		}
		if tc.args["document_path"] != nil && strings.Contains(got, "Second captured line") {
			t.Fatal("document range widened")
		}
	}
	if bundle.Checks[0].Status != "failed" {
		t.Fatal("read mutated execution status")
	}
}

func TestEvidenceReadAdmission(t *testing.T) {
	provider := &EvidenceReadProvider{Bundle: readEvidenceFixture(t)}
	for _, args := range []map[string]any{
		{}, {"check_id": "missing"}, {"check_id": "lint", "document_path": "docs/guide.md"},
		{"check_id": "lint", "finding_index": -2}, {"check_id": "lint", "finding_index": 0.5}, {"check_id": "lint", "finding_index": true},
		{"check_id": false}, {"check_id": "lint", "finding_index": 4}, {"check_id": "lint", "start_line": 1},
		{"document_path": "missing.md", "start_line": 1, "end_line": 1},
		{"document_path": "../private.md", "start_line": 1, "end_line": 1},
		{"document_path": "docs/guide.md", "start_line": 0, "end_line": 1},
		{"document_path": "docs/guide.md", "start_line": 2, "end_line": 1},
		{"document_path": "docs/guide.md", "start_line": 1, "end_line": 30},
		{"check_id": "lint", "unknown": true},
	} {
		if got, err := provider.Execute(t.Context(), args); err == nil || got != "" {
			t.Fatalf("accepted %v: %q %v", args, got, err)
		}
	}
	if got, err := (&EvidenceReadProvider{}).Execute(t.Context(), map[string]any{"check_id": "lint"}); err == nil || got != "" || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("nil bundle: %q %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := provider.Execute(ctx, map[string]any{"check_id": "lint"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
}

func TestEvidenceReadAuthorization(t *testing.T) {
	for _, blocked := range []string{"main.go", "related.go", "docs/guide.md"} {
		t.Run(blocked, func(t *testing.T) {
			bundle := readEvidenceFixture(t)
			provider := &EvidenceReadProvider{Bundle: bundle, AllowPath: func(path string) bool { return path != blocked }}
			args := map[string]any{"check_id": "lint", "finding_index": 0}
			if blocked == "docs/guide.md" {
				args = map[string]any{"document_path": blocked, "start_line": 1, "end_line": 1}
			}
			got, err := provider.Execute(t.Context(), args)
			if err == nil || got != "" || !strings.Contains(err.Error(), "unavailable") {
				t.Fatalf("unauthorized read: %q %v", got, err)
			}
			if blocked != "docs/guide.md" {
				if got, err := provider.Execute(t.Context(), map[string]any{"check_id": "lint"}); err == nil || got != "" {
					t.Fatalf("check leaked blocked finding: %q %v", got, err)
				}
			}
			if len(bundle.Checks[0].Findings) != 1 || len(bundle.Checks[0].Findings[0].Related) != 1 {
				t.Fatal("authorization mutated captured bundle")
			}
		})
	}
	for _, location := range []string{"primary", "related", "document"} {
		bundle := readEvidenceFixture(t)
		switch location {
		case "primary":
			bundle.Checks[0].Findings[0].Path = ".env"
		case "related":
			bundle.Checks[0].Findings[0].Related[0].Path = ".env"
		case "document":
			bundle.Documents[0].Path = ".env"
		}
		if got, err := (&EvidenceReadProvider{Bundle: bundle}).Execute(t.Context(), map[string]any{"check_id": "lint"}); err == nil || got != "" {
			t.Fatalf("secret %s leaked: %q %v", location, got, err)
		}
	}
}

func TestEvidenceReadBoundedOutputAndIndexIdentity(t *testing.T) {
	bundle := readEvidenceFixture(t)
	for index := 0; index < 40; index++ {
		finding := bundle.Checks[0].Findings[0]
		finding.StartLine = index + 1
		finding.EndLine = index + 1
		finding.Message = strings.Repeat("x", 4000)
		bundle.Checks[0].Findings = append(bundle.Checks[0].Findings, finding)
	}
	provider := &EvidenceReadProvider{Bundle: bundle}
	if got, err := provider.Execute(t.Context(), map[string]any{"check_id": "lint"}); err != nil || len(got) > 65536 || !strings.Contains(got, `"kind":"check_metadata"`) || !strings.Contains(got, `"findings_omitted":41`) {
		t.Fatalf("oversized check metadata: %q %v", got, err)
	}
	got, err := provider.Execute(t.Context(), map[string]any{"check_id": "lint", "finding_index": 0})
	if err != nil || len(got) > 65536 {
		t.Fatalf("narrow finding: %q %v", got, err)
	}
	if want, err := bundle.Read("lint", 0, "", 0, 0, 65536); err != nil || want != got {
		t.Fatalf("finding index diverged: %v", err)
	}
	content := strings.Repeat("\t\n", 30000)
	hash := sha256.Sum256([]byte(content))
	bundle.Documents[0].Content = content
	bundle.Documents[0].SHA256 = hex.EncodeToString(hash[:])
	if got, err := provider.Execute(t.Context(), map[string]any{"document_path": "docs/guide.md", "start_line": 1, "end_line": 30000}); err == nil || got != "" {
		t.Fatalf("oversized document: %q %v", got, err)
	}
	if got, err := provider.Execute(t.Context(), map[string]any{"document_path": "docs/guide.md", "start_line": 1, "end_line": 1}); err != nil || len(got) > 65536 {
		t.Fatalf("narrow document: %q %v", got, err)
	}
}

func TestEvidenceReadLargeImportedCheckMetadata(t *testing.T) {
	bundle := readEvidenceFixture(t)
	check := &bundle.Checks[0]
	check.Version = "native 1.2"
	check.ConfigSHA256 = strings.Repeat("d", 64)
	check.Summary = strings.Repeat("Complete provenance remains retrievable. ", 70)
	check.Details = "OPERATOR_PRIVATE_SENTINEL excluded.go"
	check.Baseline = &evidence.Baseline{Revision: bundle.BaseSHA, Status: "failed", Version: "native 1.1", ConfigSHA256: strings.Repeat("e", 64), ReportSHA256: strings.Repeat("f", 64), State: "unavailable", Reason: "Base execution failed; comparison is unavailable."}
	for index := 0; index < 40; index++ {
		finding := check.Findings[0]
		finding.StartLine = index + 10
		finding.EndLine = index + 10
		finding.Message = strings.Repeat("x", 4000)
		check.Findings = append(check.Findings, finding)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := evidence.Load(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	before := imported.Digest()
	if before == "" {
		t.Fatal("fixture was not admitted")
	}
	selected := imported.Checks[0]
	selected.Details = ""
	structured, err := json.Marshal(selected)
	if err != nil || len(structured) <= 65536 {
		t.Fatalf("fixture does not reach metadata fallback: %d %v", len(structured), err)
	}
	provider := &EvidenceReadProvider{Bundle: imported, AllowPath: func(string) bool { return true }}
	got, err := provider.Execute(t.Context(), map[string]any{"check_id": "lint"})
	if err != nil || len(got) > 65536 || !json.Valid([]byte(got)) {
		t.Fatalf("large check header: %q %v", got, err)
	}
	var header struct {
		Kind     string         `json:"kind"`
		Metadata evidence.Check `json:"metadata"`
		Omitted  int            `json:"findings_omitted"`
	}
	if err := json.Unmarshal([]byte(got), &header); err != nil {
		t.Fatal(err)
	}
	want := selected
	want.Findings = nil
	if header.Kind != "check_metadata" || header.Omitted != len(selected.Findings) || !reflect.DeepEqual(header.Metadata, want) {
		t.Fatalf("large check lost exact metadata: %+v", header)
	}
	for _, private := range []string{"OPERATOR_PRIVATE_SENTINEL", "TYPE_SENTINEL", strings.Repeat("x", 100)} {
		if strings.Contains(got, private) {
			t.Fatal("metadata exposed logs or omitted finding bodies")
		}
	}
	index := len(selected.Findings) - 1
	actual, err := provider.Execute(t.Context(), map[string]any{"check_id": "lint", "finding_index": index})
	expected, expectedErr := imported.Read("lint", index, "", 0, 0, 65536)
	if err != nil || expectedErr != nil || actual != expected {
		t.Fatalf("metadata fallback shifted indexed read: %v %v", err, expectedErr)
	}
	if imported.Digest() != before {
		t.Fatal("metadata fallback mutated canonical bundle")
	}
	for _, location := range []string{"primary", "related"} {
		negative := *imported
		negative.Checks = append([]evidence.Check(nil), imported.Checks...)
		negative.Checks[0].Findings = append([]evidence.Finding(nil), imported.Checks[0].Findings...)
		last := len(negative.Checks[0].Findings) - 1
		if location == "primary" {
			negative.Checks[0].Findings[last].Path = "blocked.go"
		} else {
			negative.Checks[0].Findings[last].Related = []evidence.Location{{Path: "blocked.go", StartLine: 1, EndLine: 1}}
		}
		denied := &EvidenceReadProvider{Bundle: &negative, AllowPath: func(path string) bool { return path != "blocked.go" }}
		if got, err := denied.Execute(t.Context(), map[string]any{"check_id": "lint"}); err == nil || got != "" || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("%s authorization skipped by metadata fallback: %q %v", location, got, err)
		}
	}
}

func TestEvidenceReadSmallCheckRepresentation(t *testing.T) {
	bundle := readEvidenceFixture(t)
	got, err := (&EvidenceReadProvider{Bundle: bundle}).Execute(t.Context(), map[string]any{"check_id": "lint"})
	want, wantErr := bundle.Read("lint", -1, "", 0, 0, 65536)
	if err != nil || wantErr != nil || got != want {
		t.Fatalf("ordinary small check changed representation: %q %v %v", got, err, wantErr)
	}
}

func TestEvidenceReadOversizedFindingStillFails(t *testing.T) {
	bundle := readEvidenceFixture(t)
	for index := 0; index < 32; index++ {
		bundle.Checks[0].Findings[0].Related = append(bundle.Checks[0].Findings[0].Related, evidence.Location{Path: strings.Repeat("p", 3000) + fmt.Sprintf("%02d.go", index), StartLine: 1, EndLine: 1})
	}
	if err := bundle.Validate(bundle.BaseSHA, bundle.HeadSHA); err != nil {
		t.Fatal(err)
	}
	got, err := (&EvidenceReadProvider{Bundle: bundle}).Execute(t.Context(), map[string]any{"check_id": "lint", "finding_index": 0})
	if err == nil || got != "" || !strings.Contains(err.Error(), "smaller selection") {
		t.Fatalf("oversized finding unexpectedly became metadata: %q %v", got, err)
	}
}
