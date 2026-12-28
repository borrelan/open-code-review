// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCompactContextKeepsRiskAndDrilldownReceipts(t *testing.T) {
	c := sampleCheck()
	c.ID = "native-lint"
	c.Version = "native 1.2"
	c.Category = "types"
	c.Scope = "repository"
	c.ConfigSHA256 = strings.Repeat("d", 64)
	c.Summary = strings.Repeat("Bounded execution and unmeasured coverage. ", 10)
	c.Baseline = &Baseline{Revision: baseSHA, Status: "failed", Version: "native 1.1", ConfigSHA256: strings.Repeat("e", 64), ReportSHA256: strings.Repeat("f", 64), State: "unavailable", Reason: "Base execution failed; comparison is unavailable."}
	c.Findings[0].BaselineState = "updated"
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	b.Documents = []Document{policyDocument()}
	before := b.Digest()
	raw := b.Context(nil, 12288)
	var snapshot contextData
	if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
		t.Fatal(err)
	}
	check := snapshot.Checks[0]
	if snapshot.BaseSHA != baseSHA || snapshot.HeadSHA != headSHA || snapshot.PolicySHA != baseSHA || check.ID != c.ID || check.Tool != c.Tool || check.Version != c.Version || check.Category != c.Category || check.Scope != c.Scope || check.Status != c.Status || !check.ConfigKnown {
		t.Fatal("compact projection changed revisions or check facts")
	}
	if check.Baseline == nil || check.Baseline.Status != "failed" || check.Baseline.State != "unavailable" || check.Baseline.Reason != c.Baseline.Reason {
		t.Fatal("compact projection lost baseline gap")
	}
	if !check.SummaryOmitted || check.Summary == "" || !strings.HasPrefix(c.Summary, check.Summary) || len(check.Summary) > 160 {
		t.Fatal("partial execution summary was not disclosed")
	}
	if len(snapshot.Consolidated) != 1 || snapshot.Consolidated[0].Classification != "regressed" || snapshot.Consolidated[0].Sources[0].FindingIndex != 0 || snapshot.Omitted != 0 {
		t.Fatal("risk/source projection changed")
	}
	if len(snapshot.Documents) != 1 || snapshot.Documents[0].Path != "docs/policy.md" || snapshot.Documents[0].ExcerptOmitted || snapshot.Documents[0].Excerpt != policyDocument().Content {
		t.Fatal("applicable short policy excerpt or retrieval path missing")
	}
	for _, heavy := range []string{`"config_sha256"`, `"report_sha256"`, `"sha256"`, `"revision"`, strings.Repeat("d", 64)} {
		if strings.Contains(raw, heavy) {
			t.Fatalf("initial context repeats drilldown receipt %s", heavy)
		}
	}
	full, err := b.Read(check.ID, -1, "", 0, 0, 65536)
	if err != nil {
		t.Fatal(err)
	}
	var receipt Check
	if err := json.Unmarshal([]byte(full), &receipt); err != nil || receipt.ConfigSHA256 != c.ConfigSHA256 || receipt.ReportSHA256 != c.ReportSHA256 || receipt.Summary != c.Summary || receipt.Baseline == nil || *receipt.Baseline != *c.Baseline {
		t.Fatal("exact provenance lost from full check")
	}
	docRaw, err := b.Read("", -1, "docs/policy.md", 1, 3, 65536)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Revision string `json:"revision"`
		SHA256   string `json:"sha256"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal([]byte(docRaw), &doc); err != nil || doc.Revision != baseSHA || doc.SHA256 != policyDocument().SHA256 || doc.Content != policyDocument().Content {
		t.Fatal("document integrity receipt is unavailable")
	}
	// Compare the same snapshot enriched with the former inline receipts, not
	// with unrelated operator Details or a differently selected review scope.
	var expanded map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &expanded); err != nil {
		t.Fatal(err)
	}
	expanded["checks"], err = json.Marshal([]Check{receipt})
	if err != nil {
		t.Fatal(err)
	}
	expanded["documents"], err = json.Marshal(b.Documents)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := json.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= len(prior) {
		t.Fatal("initial context was not reduced")
	}
	t.Logf("initial=%d bytes; equivalent inline receipts=%d bytes", len(raw), len(prior))
	if b.Digest() != before {
		t.Fatal("projection changed canonical evidence")
	}
}

func TestCompactPolicyExcerptBoundAndResidualCapacity(t *testing.T) {
	b, err := New(baseSHA, headSHA, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := policyDocument()
	doc.Content = "Project contract: " + strings.Repeat("\u65e5", 200) + "\n"
	h := sha256.Sum256([]byte(doc.Content))
	doc.SHA256 = hex.EncodeToString(h[:])
	b.Documents = []Document{doc}
	before := b.Digest()
	raw := b.Context(nil, 12288)
	var full contextData
	if err := json.Unmarshal([]byte(raw), &full); err != nil {
		t.Fatal(err)
	}
	if len(full.Documents) != 1 || len(full.Documents[0].Excerpt) > 384 || !utf8.ValidString(full.Documents[0].Excerpt) || !strings.HasPrefix(doc.Content, full.Documents[0].Excerpt) || !strings.Contains(full.Documents[0].Excerpt, "Project contract:") || !full.Documents[0].ExcerptOmitted {
		t.Fatalf("policy excerpt bound or disclosure failed: %s", raw)
	}
	full.Documents[0].Excerpt = ""
	header, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	budget := len(header) + 1
	raw = b.Context(nil, budget)
	var narrow contextData
	if err := json.Unmarshal([]byte(raw), &narrow); err != nil {
		t.Fatal(err)
	}
	if len(raw) > budget || len(narrow.Documents) != 1 || narrow.Documents[0].Path != doc.Path || narrow.Documents[0].Excerpt != "" || !narrow.Documents[0].ExcerptOmitted {
		t.Fatalf("omitted policy text lost its recovery path: %s", raw)
	}
	if b.Digest() != before {
		t.Fatal("excerpt projection changed document integrity")
	}
}
