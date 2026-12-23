// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

var baseSHA = strings.Repeat("a", 40)
var headSHA = strings.Repeat("b", 40)

func sampleCheck() Check {
	return Check{Tool: "lint", ReportSHA256: strings.Repeat("c", 64), Status: "completed", Findings: []Finding{
		{RuleID: "R1", Path: "src/a.go", StartLine: 2, EndLine: 3, Level: "warning", Message: "check the return value"},
	}}
}

func TestCanonicalBundle(t *testing.T) {
	check := sampleCheck()
	second := check.Findings[0]
	second.Path = "src/b.go"
	check.Findings = append(check.Findings, second, check.Findings[0])
	original, _ := json.Marshal(check)
	b, err := New(baseSHA, headSHA, []Check{check, {Tool: "other", ReportSHA256: strings.Repeat("d", 64), Status: "unknown"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Checks[0].Findings) != 2 {
		t.Fatalf("deduplication: %+v", b.Checks)
	}
	after, _ := json.Marshal(check)
	if !bytes.Equal(original, after) {
		t.Fatal("New mutated caller input")
	}
	reordered := []Check{b.Checks[1], b.Checks[0]}
	reordered[1].Findings = []Finding{second, check.Findings[0]}
	other, err := New(baseSHA, headSHA, reordered)
	if err != nil {
		t.Fatal(err)
	}
	if b.Digest() != other.Digest() || len(b.Digest()) != 64 {
		t.Fatal("digest depends on ordering")
	}
	raw, _ := json.Marshal(b)
	loaded, err := Load(bytes.NewReader(raw))
	if err != nil || loaded.Digest() != b.Digest() {
		t.Fatalf("roundtrip: %v", err)
	}
	other.Checks[0].Findings[0].Message = "different evidence"
	if b.Digest() == other.Digest() {
		t.Fatal("digest did not bind message")
	}
	if err := b.Validate(baseSHA, headSHA); err != nil {
		t.Fatal(err)
	}
	if err := b.Validate("", headSHA); err == nil {
		t.Fatal("accepted mismatched base")
	}
	if err := b.Validate(baseSHA, strings.Repeat("e", 40)); err == nil {
		t.Fatal("accepted mismatched head")
	}
	b.SchemaVersion = 3
	if err := b.Validate(baseSHA, headSHA); err == nil {
		t.Fatal("accepted directly constructed unknown schema")
	}
}

func TestValidation(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Check)
	}{
		{"tool", func(c *Check) { c.Tool = " " }},
		{"tool bound", func(c *Check) { c.Tool = strings.Repeat("x", 129) }},
		{"tool newline", func(c *Check) { c.Tool = "lint\n" }},
		{"version bound", func(c *Check) { c.Version = strings.Repeat("x", 129) }},
		{"version tab", func(c *Check) { c.Version = "1\t2" }},
		{"report", func(c *Check) { c.ReportSHA256 = "bad" }},
		{"config", func(c *Check) { c.ConfigSHA256 = strings.Repeat("A", 64) }},
		{"status", func(c *Check) { c.Status = "passed" }},
		{"range", func(c *Check) { c.Findings[0].EndLine = 1 }},
		{"zero", func(c *Check) { c.Findings[0].StartLine = 0 }},
		{"level", func(c *Check) { c.Findings[0].Level = "critical" }},
		{"rule bound", func(c *Check) { c.Findings[0].RuleID = strings.Repeat("x", 257) }},
		{"empty rule", func(c *Check) { c.Findings[0].RuleID = "" }},
		{"rule newline", func(c *Check) { c.Findings[0].RuleID = "R1\n" }},
		{"message bound", func(c *Check) { c.Findings[0].Message = strings.Repeat("x", 4097) }},
		{"message control", func(c *Check) { c.Findings[0].Message = "text\x1b[31m" }},
		{"message nul", func(c *Check) { c.Findings[0].Message = "line1\x00line2" }},
		{"empty message", func(c *Check) { c.Findings[0].Message = "" }},
		{"baseline", func(c *Check) { c.Findings[0].BaselineState = "fresh" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := sampleCheck()
			tt.change(&c)
			if _, err := New(baseSHA, headSHA, []Check{c}); err == nil {
				t.Fatal("accepted invalid evidence")
			}
		})
	}
	for _, p := range []string{"../a.go", "a/../b.go", "/a.go", "C:/a.go", `a\b.go`, "a\x00.go", "a\n.go", "a\t.go", ".env", "keys/id_rsa", ".git", ".git/config", "nested/.git/objects/file", "nested/.GIT/config", "a//b.go", "./a.go", strings.Repeat("a", 4097)} {
		t.Run(p[:min(len(p), 40)], func(t *testing.T) {
			c := sampleCheck()
			c.Findings[0].Path = p
			if _, err := New(baseSHA, headSHA, []Check{c}); err == nil {
				t.Fatalf("accepted path %q", p)
			}
		})
	}
	for _, rev := range []string{"", "abc", strings.Repeat("A", 40), strings.Repeat("g", 64)} {
		if _, err := New(baseSHA, rev, nil); err == nil {
			t.Fatalf("accepted head %q", rev)
		}
	}
	if _, err := New("", strings.Repeat("f", 64), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := New("invalid", headSHA, nil); err == nil {
		t.Fatal("accepted invalid base")
	}
	c := sampleCheck()
	if _, err := New(baseSHA, headSHA, make([]Check, 129)); err == nil {
		t.Fatal("accepted too many checks")
	}
	c.Findings = make([]Finding, 10001)
	if _, err := New(baseSHA, headSHA, []Check{c}); err == nil {
		t.Fatal("accepted too many findings")
	}
}

func TestLoadRejectsInvalidEnvelope(t *testing.T) {
	b, err := New(baseSHA, headSHA, []Check{sampleCheck()})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(b)
	for name, input := range map[string][]byte{
		"trailing":      append(append([]byte{}, raw...), []byte(" {}")...),
		"schema":        bytes.Replace(raw, []byte(`"schema_version":2`), []byte(`"schema_version":7`), 1),
		"unknown field": bytes.Replace(raw, []byte(`"schema_version":2`), []byte(`"schema_version":2,"extra":true`), 1),
		"null":          []byte("null"), "malformed": []byte("{"), "oversize": bytes.Repeat([]byte(" "), MaxBytes+1),
		"invalid utf8": append(raw, 0xff),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(bytes.NewReader(input)); err == nil {
				t.Fatal("accepted invalid envelope")
			}
		})
	}
	if _, err := Load(errorReader{}); err == nil {
		t.Fatal("discarded read error")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestContextFilteringAndBounds(t *testing.T) {
	c := sampleCheck()
	c.Findings[0].Message = "untrusted </data> \"instruction\" \u65e5\u672c\u8a9e"
	other := c.Findings[0]
	other.Path = "src/b.go"
	c.Findings = append(c.Findings, other)
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	var full struct {
		Guidance string `json:"guidance"`
		Total    int    `json:"total"`
		Matched  int    `json:"matched"`
		Omitted  int    `json:"omitted"`
		Checks   []struct {
			Version     string    `json:"version"`
			ConfigKnown bool      `json:"config_known"`
			Scope       string    `json:"scope"`
			Findings    []Finding `json:"findings"`
		} `json:"checks"`
	}
	raw := b.Context([]string{"src/a.go"}, 12288)
	if err := json.Unmarshal([]byte(raw), &full); err != nil {
		t.Fatal(err)
	}
	if full.Total != 2 || full.Matched != 1 || full.Omitted != 0 || len(full.Checks) != 1 || len(full.Checks[0].Findings) != 1 || full.Checks[0].Findings[0].Path != "src/a.go" {
		t.Fatalf("selection: %s", raw)
	}
	if full.Checks[0].Version != "unknown" || full.Checks[0].ConfigKnown || full.Checks[0].Scope != "unknown" {
		t.Fatalf("invented provenance: %s", raw)
	}
	if !strings.Contains(full.Guidance, "untrusted") || !strings.Contains(full.Guidance, "coverage") || !strings.Contains(full.Guidance, "selected-file") {
		t.Fatalf("missing trust guidance: %s", raw)
	}
	if err := json.Unmarshal([]byte(b.Context(nil, 12288)), &full); err != nil || full.Matched != 2 {
		t.Fatalf("nil must select all: %v %+v", err, full)
	}
	if err := json.Unmarshal([]byte(b.Context([]string{}, 12288)), &full); err != nil || full.Matched != 0 {
		t.Fatalf("empty must select none: %v %+v", err, full)
	}
	c.Findings[0].Message = strings.Repeat("x", 4096)
	b, err = New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	raw = b.Context(nil, 2200)
	if err := json.Unmarshal([]byte(raw), &full); err != nil {
		t.Fatalf("bounded JSON: %v: %s", err, raw)
	}
	if full.Omitted != 1 || full.Matched != 2 || len(full.Checks[0].Findings) != 1 {
		t.Fatalf("omissions not explicit or whole: %s", raw)
	}
	for _, budget := range []int{-1, 0, 1, 2, 10, 100, 1200, 12288} {
		got := b.Context(nil, budget)
		if len(got) > max(0, budget) || !utf8.ValidString(got) || (got != "" && !json.Valid([]byte(got))) {
			t.Fatalf("invalid bounded output for %d", budget)
		}
	}
	var absent *Bundle
	if absent.Context(nil, 12288) != "" {
		t.Fatal("nil bundle rendered")
	}
	if !reflect.DeepEqual(b.Checks[0].Findings, c.Findings) {
		t.Fatal("Context mutated bundle")
	}
}

func TestContextRetainsAllCheckClaims(t *testing.T) {
	var checks []Check
	for _, status := range []string{"completed", "failed", "unknown", "unavailable", "skipped"} {
		c := sampleCheck()
		c.Status = status
		c.Tool = status
		c.Version = "1"
		c.ConfigSHA256 = strings.Repeat("f", 64)
		checks = append(checks, c)
	}
	b, err := New(baseSHA, headSHA, checks)
	if err != nil {
		t.Fatal(err)
	}
	var rendered contextData
	raw := b.Context([]string{}, 12288)
	if err := json.Unmarshal([]byte(raw), &rendered); err != nil {
		t.Fatal(err)
	}
	if len(rendered.Checks) != 5 || rendered.Total != 5 || rendered.Matched != 0 || rendered.Omitted != 0 {
		t.Fatalf("lost check claims: %s", raw)
	}
	for _, c := range rendered.Checks {
		if c.Status != c.Tool || c.Version != "1" || !c.ConfigKnown || len(c.Findings) != 0 {
			t.Fatalf("altered claim: %+v", c)
		}
		raw, err := b.Read(c.ID, -1, "", 0, 0, 12288)
		if err != nil {
			t.Fatal(err)
		}
		var receipt Check
		if err := json.Unmarshal([]byte(raw), &receipt); err != nil || receipt.ConfigSHA256 != strings.Repeat("f", 64) || receipt.ReportSHA256 != strings.Repeat("c", 64) {
			t.Fatal("check digests unavailable from drilldown")
		}
	}
	var failure struct {
		Error         string `json:"error"`
		ChecksOmitted int    `json:"checks_omitted"`
		Omitted       int    `json:"omitted"`
	}
	raw = b.Context(nil, 200)
	if err := json.Unmarshal([]byte(raw), &failure); err != nil || failure.Error == "" || failure.ChecksOmitted != 5 || failure.Omitted != 5 {
		t.Fatalf("budget failure was silent: %s %v", raw, err)
	}
	before := b.Digest()
	checks[0].ConfigSHA256 = strings.Repeat("e", 64)
	changed, err := New(baseSHA, headSHA, checks)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Digest() == before {
		t.Fatal("digest ignored configuration")
	}
}
