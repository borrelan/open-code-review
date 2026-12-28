// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBaselineFailureProvenanceAndCopying(t *testing.T) {
	c := sampleCheck()
	c.Baseline = &Baseline{Revision: baseSHA, Status: "failed", Version: "9", ConfigSHA256: strings.Repeat("d", 64), ReportSHA256: strings.Repeat("e", 64), State: "unavailable", Reason: "base execution failed"}
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot contextData
	if err := json.Unmarshal([]byte(b.Context(nil, 12288)), &snapshot); err != nil || snapshot.Checks[0].Baseline == nil || snapshot.Checks[0].Baseline.Status != "failed" || snapshot.Checks[0].Baseline.Reason != "base execution failed" {
		t.Fatal("failed baseline disappeared from snapshot")
	}
	before := b.Digest()
	filtered := b.FilterPaths(func(string) bool { return true })
	filtered.Checks[0].Baseline.Reason = "version mismatch"
	if c.Baseline.Reason != "base execution failed" || b.Checks[0].Baseline.Reason != "base execution failed" || b.Digest() != before || filtered.Digest() == before {
		t.Fatal("baseline copying or digest binding failed")
	}
	for _, change := range []func(*Baseline){func(v *Baseline) { v.Revision = "short" }, func(v *Baseline) { v.Status = "passed" }, func(v *Baseline) { v.State = "trusted" }, func(v *Baseline) { v.ConfigSHA256 = "bad" }, func(v *Baseline) { v.ReportSHA256 = "bad" }, func(v *Baseline) { v.Reason = strings.Repeat("x", 1025) }} {
		bad := *c.Baseline
		change(&bad)
		copy := c
		copy.Baseline = &bad
		if _, err := New(baseSHA, headSHA, []Check{copy}); err == nil {
			t.Fatal("invalid baseline claim accepted")
		}
	}
	legacy := &Bundle{SchemaVersion: 1, BaseSHA: baseSHA, HeadSHA: headSHA, Checks: []Check{sampleCheck()}}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"baseline":null,`, `"baseline":{},`} {
		if _, err := Load(strings.NewReader(strings.Replace(string(raw), `"tool":`, field+`"tool":`, 1))); err == nil {
			t.Fatal("legacy schema declared baseline")
		}
	}
	legacy.Checks[0].Baseline = c.Baseline
	if legacy.Validate(baseSHA, headSHA) == nil {
		t.Fatal("legacy direct baseline accepted")
	}
}

func TestFilterWithholdsImportedDetailsWithoutPathDenial(t *testing.T) {
	c := sampleCheck()
	c.Details = "PRIVATE_IMPORTED_SENTINEL /host/credentials"
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	filtered := b.FilterPaths(func(string) bool { return true })
	if filtered.excluded.Details != 1 || filtered.Checks[0].ID != b.Checks[0].ID || filtered.Checks[0].ReportSHA256 != b.Checks[0].ReportSHA256 || b.Checks[0].Details != c.Details {
		t.Fatal("withholding changed check identity or operator evidence")
	}
	for _, text := range []string{filtered.Context(nil, 12288), func() string {
		v, err := filtered.Catalog(0, 32, 65536)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}(), func() string {
		v, err := filtered.Read(filtered.Checks[0].ID, -1, "", 0, 0, 65536)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}()} {
		if strings.Contains(text, "PRIVATE_IMPORTED_SENTINEL") {
			t.Fatal("unlocated imported output bypassed model privacy")
		}
	}
}

func TestBaselineClaimsMatchComparisonAndRiskState(t *testing.T) {
	control := sampleCheck()
	control.Status = "completed"
	control.Version = "1.0"
	control.ConfigSHA256 = strings.Repeat("d", 64)
	control.Baseline = &Baseline{Revision: baseSHA, Status: "completed", Version: control.Version, ConfigSHA256: control.ConfigSHA256, ReportSHA256: strings.Repeat("e", 64), State: "comparable"}
	if _, err := New(baseSHA, headSHA, []Check{control}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Check){
		func(c *Check) { c.Baseline.Revision = strings.Repeat("f", 40) },
		func(c *Check) { c.Baseline.Revision = "" },
		func(c *Check) { c.Baseline.Status = "failed" },
		func(c *Check) { c.Status = "failed" },
		func(c *Check) { c.Baseline.ConfigSHA256 = strings.Repeat("f", 64) },
		func(c *Check) { c.Baseline.ReportSHA256 = "" },
		func(c *Check) { c.Baseline.Version = "2.0" },
		func(c *Check) { c.Version = ""; c.Baseline.Version = "" },
		func(c *Check) { c.Version = "unknown"; c.Baseline.Version = "unknown" },
		func(c *Check) { c.Baseline.State = "not_applicable" },
		func(c *Check) { c.Baseline.State = "unavailable"; c.Baseline.Reason = "" },
	} {
		bad := control
		baseline := *control.Baseline
		bad.Baseline = &baseline
		change(&bad)
		raw, err := json.Marshal(Bundle{SchemaVersion: 2, BaseSHA: baseSHA, HeadSHA: headSHA, Checks: []Check{bad}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Load(strings.NewReader(string(raw))); err == nil {
			t.Fatalf("contradictory baseline accepted: %s", raw)
		}
	}
	root := control
	root.Baseline = &Baseline{Status: "skipped", State: "not_applicable", Reason: "No comparison base exists."}
	if _, err := New("", headSHA, []Check{root}); err != nil {
		t.Fatal(err)
	}
	if _, err := New("", headSHA, []Check{control}); err == nil {
		t.Fatal("root comparison accepted an executed baseline")
	}
}
