// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func policyDocument() Document {
	content := "Policy\nReview contracts.\nCheck ownership.\n"
	h := sha256.Sum256([]byte(content))
	return Document{Path: "docs/policy.md", Revision: baseSHA, SHA256: hex.EncodeToString(h[:]), Content: content}
}

func TestSchemaEvolutionAndLegacyDigest(t *testing.T) {
	legacy := &Bundle{SchemaVersion: 1, BaseSHA: baseSHA, HeadSHA: headSHA, Checks: []Check{sampleCheck()}}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	if loaded.SchemaVersion != 1 || loaded.Digest() != hex.EncodeToString(h[:]) || loaded.Checks[0].ID != "" {
		t.Fatal("legacy identity migrated during load")
	}
	for _, forged := range []string{
		strings.Replace(string(raw), `"tool":`, `"id":"","tool":`, 1),
		strings.Replace(string(raw), `"checks":`, `"documents":[],"checks":`, 1),
		strings.Replace(string(raw), `"rule_id":`, `"related":null,"rule_id":`, 1),
	} {
		if _, err := Load(strings.NewReader(forged)); err == nil {
			t.Fatal("schema1 admitted explicit empty extension")
		}
	}
	legacy.Checks[0].Category = "types"
	if legacy.Validate(baseSHA, headSHA) == nil {
		t.Fatal("schema1 admitted extension")
	}
	b, err := New(baseSHA, headSHA, []Check{sampleCheck()})
	if err != nil {
		t.Fatal(err)
	}
	if b.SchemaVersion != 2 || b.Checks[0].ID == "" {
		t.Fatal("new snapshot lacks schema2 identity")
	}
	id := b.Checks[0].ID
	copy, err := New(baseSHA, headSHA, []Check{sampleCheck()})
	if err != nil || copy.Checks[0].ID != id {
		t.Fatal("unstable check ID")
	}
	b.Documents = []Document{policyDocument()}
	if err := b.Validate(baseSHA, headSHA); err != nil {
		t.Fatal(err)
	}
	before := b.Digest()
	b.Documents[0].Content = "tampered"
	if b.Validate(baseSHA, headSHA) == nil || b.Digest() != "" {
		t.Fatal("accepted document hash mismatch")
	}
	if before == "" {
		t.Fatal("valid document did not enter digest")
	}
}

func TestLegacyDigestWithEscapedToolNames(t *testing.T) {
	c := sampleCheck()
	other := sampleCheck()
	c.Tool = `"quoted`
	other.Tool = "Alpha"
	checks := []Check{c, other}
	sort.Slice(checks, func(i, j int) bool {
		a, _ := json.Marshal(checks[i])
		b, _ := json.Marshal(checks[j])
		return string(a) < string(b)
	})
	legacy := &Bundle{SchemaVersion: 1, BaseSHA: baseSHA, HeadSHA: headSHA, Checks: checks}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	loaded, err := Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Digest() != hex.EncodeToString(h[:]) {
		t.Fatal("legacy ordering changed the sealed digest")
	}
}

func TestSnapshotClassifications(t *testing.T) {
	c := sampleCheck()
	c.Findings = nil
	for i, state := range []string{"new", "updated", "unchanged", "absent", ""} {
		f := sampleCheck().Findings[0]
		f.StartLine = i + 1
		f.EndLine = i + 1
		f.BaselineState = state
		c.Findings = append(c.Findings, f)
	}
	f := sampleCheck().Findings[0]
	f.Suppressed = true
	f.BaselineState = "new"
	c.Findings = append(c.Findings, f)
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot contextData
	if err := json.Unmarshal([]byte(b.Context(nil, 12288)), &snapshot); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"new", "regressed", "baseline", "absent", "unknown", "suppressed"} {
		if snapshot.Counts[kind] != 1 {
			t.Fatalf("classification %s: %+v", kind, snapshot.Counts)
		}
	}
	if len(snapshot.Consolidated) != 6 || snapshot.Omitted != 0 {
		t.Fatal("distinct baseline or suppression evidence was consolidated")
	}
}

func TestSnapshotValidationAndCopying(t *testing.T) {
	c := sampleCheck()
	c.Category = "duplication"
	c.Scope = "repository"
	c.Summary = "clone claims"
	c.Findings[0].Related = []Location{{Path: "src/b.go", StartLine: 4, EndLine: 6}, {Path: "src/b.go", StartLine: 4, EndLine: 6}}
	before, _ := json.Marshal(c)
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(c)
	if !bytes.Equal(before, after) || len(b.Checks[0].Findings[0].Related) != 1 {
		t.Fatal("related normalization mutated caller or retained duplicates")
	}
	b.Checks[0].Findings[0].Related[0].Path = "src/c.go"
	if c.Findings[0].Related[0].Path != "src/b.go" {
		t.Fatal("related locations share mutable storage")
	}
	for _, change := range []func(*Bundle){
		func(b *Bundle) { b.Checks[0].Category = "everything" }, func(b *Bundle) { b.Checks[0].Scope = "whole_world" },
		func(b *Bundle) {
			b.Checks[0].Findings[0].Related = []Location{{Path: ".env", StartLine: 1, EndLine: 1}}
		},
		func(b *Bundle) {
			b.Checks[0].Findings[0].Related = []Location{{Path: "src/b.go", StartLine: 3, EndLine: 2}}
		},
		func(b *Bundle) { b.Documents = []Document{policyDocument()}; b.Documents[0].Path = ".git/config" },
		func(b *Bundle) { b.Documents = []Document{policyDocument()}; b.Documents[0].Revision = headSHA },
		func(b *Bundle) { b.Documents = make([]Document, 17) },
		func(b *Bundle) {
			b.Documents = []Document{policyDocument()}
			b.Documents[0].Content = strings.Repeat("x", 65537)
		},
	} {
		candidate, err := New(baseSHA, headSHA, []Check{c})
		if err != nil {
			t.Fatal(err)
		}
		change(candidate)
		if candidate.Validate(baseSHA, headSHA) == nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
}

func TestSnapshotRetrieval(t *testing.T) {
	b, err := New(baseSHA, headSHA, []Check{sampleCheck()})
	if err != nil {
		t.Fatal(err)
	}
	b.Documents = []Document{policyDocument()}
	id := b.Checks[0].ID
	raw, err := b.Read(id, -1, "", 0, 0, 12288)
	if err != nil {
		t.Fatal(err)
	}
	var check Check
	if err := json.Unmarshal([]byte(raw), &check); err != nil || len(check.Findings) != 1 || check.ID != id {
		t.Fatalf("full check: %s %v", raw, err)
	}
	raw, err = b.Read(id, 0, "", 0, 0, 12288)
	if err != nil {
		t.Fatal(err)
	}
	var finding Finding
	if err := json.Unmarshal([]byte(raw), &finding); err != nil || finding.Message != b.Checks[0].Findings[0].Message {
		t.Fatalf("finding: %s %v", raw, err)
	}
	raw, err = b.Read("", -1, "docs/policy.md", 2, 3, 12288)
	if err != nil {
		t.Fatal(err)
	}
	var excerpt struct {
		Content  string `json:"content"`
		Revision string `json:"revision"`
		SHA256   string `json:"sha256"`
	}
	if err := json.Unmarshal([]byte(raw), &excerpt); err != nil || excerpt.Content != "Review contracts.\nCheck ownership.\n" || excerpt.Revision != baseSHA || excerpt.SHA256 != policyDocument().SHA256 {
		t.Fatalf("precise excerpt: %s %v", raw, err)
	}
	for _, args := range []struct {
		id                string
		index             int
		path              string
		start, end, limit int
	}{
		{id, 2, "", 0, 0, 1000}, {"missing", -1, "", 0, 0, 1000}, {id, -1, "docs/policy.md", 1, 1, 1000},
		{"", -1, "docs/policy.md", 0, 2, 1000}, {"", -1, "docs/policy.md", 2, 99, 1000}, {"", -1, "../policy.md", 1, 1, 1000},
		{"", -1, "docs/policy.md", 1, 1, 1}, {id, -2, "", 0, 0, 1000},
	} {
		if _, err := b.Read(args.id, args.index, args.path, args.start, args.end, args.limit); err == nil {
			t.Fatalf("accepted retrieval %+v", args)
		}
	}
}

func TestConsolidatedSnapshotProvenance(t *testing.T) {
	c := sampleCheck()
	c.Category = "types"
	c.Scope = "repository"
	c.Findings[0].Related = []Location{{Path: "src/b.go", StartLine: 5, EndLine: 5}}
	other := c
	other.Tool = "second"
	other.ReportSHA256 = strings.Repeat("d", 64)
	b, err := New(baseSHA, headSHA, []Check{c, other})
	if err != nil {
		t.Fatal(err)
	}
	b.Documents = []Document{policyDocument()}
	raw := b.Context([]string{"src/b.go"}, 12288)
	var output struct {
		Matched      int `json:"matched"`
		Consolidated []struct {
			Sources []struct {
				CheckID string `json:"check_id"`
				RuleID  string `json:"rule_id"`
			} `json:"sources"`
		} `json:"consolidated"`
		Documents []struct {
			Path           string `json:"path"`
			Excerpt        string `json:"excerpt"`
			ExcerptOmitted bool   `json:"excerpt_omitted"`
		} `json:"documents"`
	}
	if err := json.Unmarshal([]byte(raw), &output); err != nil {
		t.Fatal(err)
	}
	if output.Matched != 2 || len(output.Consolidated) != 1 || len(output.Consolidated[0].Sources) != 2 || len(output.Documents) != 1 || output.Documents[0].Path != policyDocument().Path || output.Documents[0].ExcerptOmitted || output.Documents[0].Excerpt != policyDocument().Content {
		t.Fatalf("lost snapshot data: %s", raw)
	}
	docRaw, err := b.Read("", -1, output.Documents[0].Path, 1, 3, 12288)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		SHA256   string `json:"sha256"`
		Revision string `json:"revision"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal([]byte(docRaw), &receipt); err != nil || receipt.SHA256 != policyDocument().SHA256 || receipt.Revision != baseSHA || receipt.Content != policyDocument().Content {
		t.Fatal("policy integrity/content unavailable from drilldown")
	}
	for _, s := range output.Consolidated[0].Sources {
		if s.CheckID == "" || s.RuleID != "R1" {
			t.Fatalf("lost source: %+v", s)
		}
	}
	before := b.Digest()
	_ = b.Context(nil, 1400)
	if before != b.Digest() {
		t.Fatal("snapshot rendering mutated canonical evidence")
	}
	if !strings.Contains(raw, "no scanner warning does not mean no defect") {
		t.Fatal("snapshot treats scanners as review verdict")
	}
	other.Findings = append([]Finding{}, other.Findings...)
	other.Findings[0].BaselineState = "updated"
	changed, err := New(baseSHA, headSHA, []Check{c, other})
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(changed.Checks, b.Checks) {
		t.Fatal("baseline classification was lost")
	}
}

func TestAdmissionFilter(t *testing.T) {
	c := sampleCheck()
	c.ID = "owned-check"
	c.Scope = "repository"
	c.Summary = "original execution summary"
	c.Findings[0].Related = []Location{{Path: "private/peer.go", StartLine: 1, EndLine: 1}}
	denied := c.Findings[0]
	denied.Path = "private/blocked.go"
	c.Findings = append(c.Findings, denied)
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	b.Documents = []Document{policyDocument()}
	before := b.Digest()
	unchanged := b.FilterPaths(func(string) bool { return true })
	if unchanged.Digest() != before {
		t.Fatal("admission without exclusions changed identity")
	}
	filtered := b.FilterPaths(func(p string) bool { return strings.HasPrefix(p, "src/") })
	if b.Digest() != before || len(filtered.Checks) != 1 || len(filtered.Checks[0].Findings) != 1 || len(filtered.Checks[0].Findings[0].Related) != 0 || len(filtered.Documents) != 0 {
		t.Fatal("filter mutated original or retained unauthorized content")
	}
	if filtered.Checks[0].ID != "owned-check" || filtered.Checks[0].Summary != c.Summary || filtered.Checks[0].ReportSHA256 != c.ReportSHA256 {
		t.Fatal("filter changed check claims")
	}
	raw := filtered.Context(nil, 12288)
	if strings.Contains(raw, "private/") || strings.Contains(raw, "docs/policy") || !strings.Contains(raw, `"excluded":{"findings":1,"related":1,"documents":1,"details":0}`) {
		t.Fatalf("filter leaked or hid exclusions: %s", raw)
	}
	if _, err := filtered.Read("", -1, "docs/policy.md", 1, 1, 12288); err == nil {
		t.Fatal("retrieved excluded policy")
	}
	if len(b.FilterPaths(nil).Checks[0].Findings) != 0 {
		t.Fatal("nil authorization was permissive")
	}
}

func TestIndependentPolicyRevision(t *testing.T) {
	policySHA := strings.Repeat("d", 40)
	b, err := New(baseSHA, headSHA, []Check{sampleCheck()})
	if err != nil {
		t.Fatal(err)
	}
	before := b.Digest()
	doc := policyDocument()
	doc.Revision = policySHA
	b.Documents = []Document{doc}
	if b.Validate(baseSHA, headSHA) == nil {
		t.Fatal("document admitted without its declared policy revision")
	}
	b.PolicySHA = policySHA
	if err := b.Validate(baseSHA, headSHA); err != nil {
		t.Fatal(err)
	}
	if b.Digest() == "" || b.Digest() == before {
		t.Fatal("policy binding did not enter digest")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(bytes.NewReader(raw))
	if err != nil || loaded.PolicySHA != policySHA || loaded.Digest() != b.Digest() {
		t.Fatalf("policy roundtrip: %v", err)
	}
	filtered := loaded.FilterPaths(func(string) bool { return true })
	if filtered.PolicySHA != policySHA || filtered.Digest() != loaded.Digest() {
		t.Fatal("canonical filter lost separate policy binding")
	}
	var snapshot struct {
		BaseSHA   string `json:"base_sha"`
		HeadSHA   string `json:"head_sha"`
		PolicySHA string `json:"policy_sha"`
	}
	if err := json.Unmarshal([]byte(loaded.Context(nil, 12288)), &snapshot); err != nil || snapshot.BaseSHA != baseSHA || snapshot.HeadSHA != headSHA || snapshot.PolicySHA != policySHA {
		t.Fatalf("snapshot policy disclosure: %+v %v", snapshot, err)
	}
	loaded.PolicySHA = "short"
	if loaded.Validate(baseSHA, headSHA) == nil {
		t.Fatal("accepted abbreviated policy SHA")
	}
	legacy := &Bundle{SchemaVersion: 1, BaseSHA: baseSHA, HeadSHA: headSHA, PolicySHA: policySHA, Checks: []Check{sampleCheck()}}
	if legacy.Validate(baseSHA, headSHA) == nil {
		t.Fatal("schema1 admitted policy SHA")
	}
	legacy.PolicySHA = ""
	raw, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"policy_sha":"",`, `"policy_sha":null,`, `"policy_sha":"` + policySHA + `",`} {
		forged := strings.Replace(string(raw), `"checks":`, field+`"checks":`, 1)
		if _, err := Load(strings.NewReader(forged)); err == nil {
			t.Fatal("schema1 loaded explicit policy field")
		}
	}
	root, err := New("", headSHA, nil)
	if err != nil {
		t.Fatal(err)
	}
	root.Documents = []Document{policyDocument()}
	if root.Validate("", headSHA) == nil {
		t.Fatal("root snapshot fabricated a policy binding")
	}
}

func TestSnapshotRiskPriorityUnderBudget(t *testing.T) {
	c := sampleCheck()
	c.Findings = nil
	for _, v := range []struct {
		rule, state, level string
		suppressed         bool
	}{
		{"A-baseline", "unchanged", "error", false},
		{"B-suppressed", "new", "error", true},
		{"X-unknown", "", "error", false},
		{"Y-regression", "updated", "warning", false},
		{"Z-new-risk", "new", "error", false},
	} {
		f := sampleCheck().Findings[0]
		f.RuleID = v.rule
		f.BaselineState = v.state
		f.Level = v.level
		f.Suppressed = v.suppressed
		f.Message = strings.Repeat("x", 500)
		c.Findings = append(c.Findings, f)
	}
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	var full contextData
	if err := json.Unmarshal([]byte(b.Context(nil, 12288)), &full); err != nil {
		t.Fatal(err)
	}
	if len(full.Consolidated) != 5 || full.Omitted != 0 {
		t.Fatal("full snapshot was capped")
	}
	for i, want := range []string{"Z-new-risk", "Y-regression", "X-unknown", "A-baseline", "B-suppressed"} {
		if full.Consolidated[i].Sources[0].RuleID != want {
			t.Fatalf("wrong risk ordering: %+v", full.Consolidated)
		}
	}
	raw := b.Context(nil, 2500)
	var bounded contextData
	if err := json.Unmarshal([]byte(raw), &bounded); err != nil {
		t.Fatal(err)
	}
	if len(raw) > 2500 || len(bounded.Consolidated) < 1 || len(bounded.Consolidated) > 2 || bounded.Consolidated[0].Sources[0].RuleID != "Z-new-risk" || bounded.Omitted != 5-len(bounded.Consolidated) {
		t.Fatalf("budget displaced new risk or lost omissions: %s", raw)
	}
	for _, item := range bounded.Consolidated {
		source := item.Sources[0]
		selection, err := b.Read(source.CheckID, source.FindingIndex, "", 0, 0, 12288)
		if err != nil {
			t.Fatal(err)
		}
		var f Finding
		if err := json.Unmarshal([]byte(selection), &f); err != nil || f.RuleID != source.RuleID {
			t.Fatal("priority sort changed canonical retrieval indices")
		}
	}
}

func TestCheckFailureDetailsOnDemand(t *testing.T) {
	c := sampleCheck()
	c.Status = "failed"
	c.Findings = nil
	c.Details = "compiler failed:\r\n\tmissing required implementation\n"
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	before := b.Digest()
	snapshot := b.Context(nil, 12288)
	var view struct {
		Checks []map[string]json.RawMessage `json:"checks"`
	}
	if err := json.Unmarshal([]byte(snapshot), &view); err != nil || len(view.Checks) != 1 {
		t.Fatal("snapshot did not retain check status")
	}
	_, hasDetails := view.Checks[0]["details"]
	if strings.Contains(snapshot, "missing required implementation") || hasDetails || !strings.Contains(snapshot, `"status":"failed"`) {
		t.Fatalf("snapshot leaked native diagnostic: %s", snapshot)
	}
	raw, err := b.Read(b.Checks[0].ID, -1, "", 0, 0, 24576)
	if err != nil {
		t.Fatal(err)
	}
	var retrieved Check
	if err := json.Unmarshal([]byte(raw), &retrieved); err != nil || retrieved.Details != c.Details || len(retrieved.Findings) != 0 {
		t.Fatal("on-demand failure excerpt was lost or promoted to a finding")
	}
	encoded, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(bytes.NewReader(encoded))
	if err != nil || loaded.Checks[0].Details != c.Details || loaded.Digest() != before {
		t.Fatal("details did not roundtrip with digest binding")
	}
	loaded.Checks[0].Details = "different failure"
	if loaded.Digest() == before {
		t.Fatal("digest ignored failure details")
	}
	for _, details := range []string{strings.Repeat("x", 16385), "text\x1b[31m", "text\x00", string([]byte{0xff})} {
		bad := c
		bad.Details = details
		if _, err := New(baseSHA, headSHA, []Check{bad}); err == nil {
			t.Fatal("accepted unbounded or unsafe details")
		}
	}
	c.Details = strings.Repeat("x", 16384)
	if _, err := New(baseSHA, headSHA, []Check{c}); err != nil {
		t.Fatal("rejected exact details byte bound")
	}
	legacy := &Bundle{SchemaVersion: 1, BaseSHA: baseSHA, HeadSHA: headSHA, Checks: []Check{sampleCheck()}}
	encoded, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"details":"",`, `"details":null,`, `"details":"failed",`} {
		forged := strings.Replace(string(encoded), `"tool":`, field+`"tool":`, 1)
		if _, err := Load(strings.NewReader(forged)); err == nil {
			t.Fatal("schema1 loaded details extension")
		}
	}
	legacy.Checks[0].Details = "failed"
	if legacy.Validate(baseSHA, headSHA) == nil {
		t.Fatal("direct schema1 details accepted")
	}
}

func TestIdenticalCheckIDsCoalesceWithoutLosingRetrieval(t *testing.T) {
	imported, err := FromSARIF([]byte(validSARIF))
	if err != nil {
		t.Fatal(err)
	}
	checks := append(append([]Check{}, imported...), imported...)
	before, err := json.Marshal(checks)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(baseSHA, headSHA, checks)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Checks) != 2 {
		t.Fatalf("identical imported runs did not coalesce: %+v", b.Checks)
	}
	after, err := json.Marshal(checks)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("coalescing mutated imported payload")
	}
	var snapshot contextData
	if err := json.Unmarshal([]byte(b.Context(nil, 12288)), &snapshot); err != nil || len(snapshot.Checks) != 2 || snapshot.Total != 2 || snapshot.Omitted != 0 {
		t.Fatalf("coalesced snapshot: %+v %v", snapshot, err)
	}
	for _, c := range b.Checks {
		raw, err := b.Read(c.ID, -1, "", 0, 0, 12288)
		if err != nil {
			t.Fatal(err)
		}
		var retrieved Check
		if err := json.Unmarshal([]byte(raw), &retrieved); err != nil || retrieved.ID != c.ID || retrieved.ReportSHA256 != c.ReportSHA256 || len(retrieved.Findings) != len(c.Findings) {
			t.Fatal("coalesced check ID no longer resolves unambiguously")
		}
	}
	checks = nil
	for i := 0; i < 64; i++ {
		checks = append(checks, imported...)
	}
	if atLimit, err := New(baseSHA, headSHA, checks); err != nil || len(atLimit.Checks) != 2 {
		t.Fatalf("128 identical check inputs must coalesce: %v", err)
	}
	checks = append(checks, imported...)
	if _, err := New(baseSHA, headSHA, checks); err == nil || !strings.Contains(err.Error(), "128 checks") {
		t.Fatalf("130 raw checks bypassed aggregate limit: %v", err)
	}
}

func TestConflictingDuplicateCheckIDRejected(t *testing.T) {
	original := sampleCheck()
	original.ID = "same-check"
	for _, change := range []func(*Check){
		func(c *Check) { c.Status = "failed" }, func(c *Check) { c.Version = "different" }, func(c *Check) { c.Details = "failure excerpt" },
		func(c *Check) { c.Summary = "different" }, func(c *Check) { c.Scope = "repository" }, func(c *Check) { c.ReportSHA256 = strings.Repeat("e", 64) },
		func(c *Check) {
			c.Findings = append([]Finding{}, c.Findings...)
			c.Findings[0].Message = "different diagnostic"
		},
	} {
		other := original
		change(&other)
		if _, err := New(baseSHA, headSHA, []Check{original, other}); err == nil {
			t.Fatal("conflicting full payload shared a check ID")
		}
	}
	large := original
	large.Findings = nil
	for i := 0; i < 5001; i++ {
		large.Findings = append(large.Findings, original.Findings[0])
	}
	if _, err := New(baseSHA, headSHA, []Check{large, large}); err == nil || !strings.Contains(err.Error(), "10000 findings") {
		t.Fatalf("duplicate payload bypassed raw finding limit: %v", err)
	}
}
