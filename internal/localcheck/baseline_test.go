// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/evidence"
)

func baselineFixtures(t *testing.T) (*snapshot, *snapshot, evidence.Check, evidence.Check) {
	t.Helper()
	base := &snapshot{SHA: strings.Repeat("a", 40), Dir: t.TempDir(), Files: map[string]treeFile{"example.go": {Path: "example.go"}}}
	head := &snapshot{SHA: strings.Repeat("b", 40), Dir: t.TempDir(), Files: map[string]treeFile{"example.go": {Path: "example.go"}}}
	fixtureWrite(t, base.Dir, "example.go", "package example\nvar identical = 1\n")
	fixtureWrite(t, head.Dir, "example.go", "// inserted\npackage example\nvar identical = 1\n")
	old := evidence.Check{ID: "lint", Tool: "native", Category: "smells", Status: "completed", Version: "1", ConfigSHA256: strings.Repeat("c", 64), ReportSHA256: strings.Repeat("d", 64), Findings: []evidence.Finding{{RuleID: "R1", Path: "example.go", StartLine: 2, EndLine: 2, Level: "warning", Message: "Finding"}}}
	current := old
	current.Findings = append([]evidence.Finding(nil), old.Findings...)
	current.Findings[0].StartLine = 3
	current.Findings[0].EndLine = 3
	current.ReportSHA256 = strings.Repeat("e", 64)
	return base, head, old, current
}

func TestBaselineRiskTransitionsRemainLineShiftStable(t *testing.T) {
	for _, tc := range []struct {
		name, oldLevel, newLevel     string
		oldSuppressed, newSuppressed bool
		want                         string
	}{
		{"same warning", "warning", "warning", false, false, "unchanged"},
		{"severity escalated", "warning", "error", false, false, "updated"},
		{"note escalated", "note", "warning", false, false, "updated"},
		{"severity decreased", "error", "warning", false, false, "unchanged"},
		{"suppression removed", "warning", "warning", true, false, "updated"},
		{"suppression added", "warning", "warning", false, true, "unchanged"},
		{"decreased but suppression removed", "error", "warning", true, false, "updated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, head, old, current := baselineFixtures(t)
			old.Findings[0].Level = tc.oldLevel
			old.Findings[0].Suppressed = tc.oldSuppressed
			current.Findings[0].Level = tc.newLevel
			current.Findings[0].Suppressed = tc.newSuppressed
			checks := []evidence.Check{current}
			compareFindings(base, head, []evidence.Check{old}, checks)
			if checks[0].Findings[0].BaselineState != tc.want || checks[0].Baseline == nil || checks[0].Baseline.State != "comparable" {
				t.Fatalf("risk transition: %+v", checks[0])
			}
			b := checks[0].Baseline
			if b.Revision != base.SHA || b.Status != "completed" || b.Version != "1" || b.ConfigSHA256 != old.ConfigSHA256 || b.ReportSHA256 != old.ReportSHA256 {
				t.Fatalf("baseline provenance was not retained: %+v", b)
			}
		})
	}
}

func TestBaselineDuplicateRiskMatchesPreferExactAttributes(t *testing.T) {
	for _, newLevels := range [][]string{{"error", "warning"}, {"error", "error"}} {
		base, head, old, current := baselineFixtures(t)
		otherOld := old.Findings[0]
		otherOld.Level = "error"
		old.Findings = append(old.Findings, otherOld)
		current.Findings = append(current.Findings, current.Findings[0])
		for i, level := range newLevels {
			current.Findings[i].Level = level
		}
		checks := []evidence.Check{current}
		compareFindings(base, head, []evidence.Check{old}, checks)
		if checks[0].Findings[0].BaselineState != "unchanged" {
			t.Fatal("identical error was matched to the warning and falsely escalated")
		}
		want := "unchanged"
		if newLevels[1] == "error" {
			want = "updated"
		}
		if checks[0].Findings[1].BaselineState != want {
			t.Fatalf("remaining duplicate risk was misclassified: %+v", checks[0].Findings)
		}
	}
	base, head, old, current := baselineFixtures(t)
	other := old.Findings[0]
	other.Suppressed = true
	old.Findings = append([]evidence.Finding{other}, old.Findings[0])
	current.Findings = append(current.Findings, current.Findings[0])
	checks := []evidence.Check{current}
	compareFindings(base, head, []evidence.Check{old}, checks)
	if checks[0].Findings[0].BaselineState != "unchanged" || checks[0].Findings[1].BaselineState != "updated" {
		t.Fatalf("suppression duplicate matching lost the identical risk first: %+v", checks[0].Findings)
	}
}

func TestBaselineUnavailableOutcomesRemainVisible(t *testing.T) {
	for _, kind := range []string{"base failed", "head failed", "base version unknown", "head version unknown", "version mismatch", "configuration mismatch", "configuration unknown", "base missing"} {
		t.Run(kind, func(t *testing.T) {
			base, head, old, current := baselineFixtures(t)
			switch kind {
			case "base failed":
				old.Status = "failed"
			case "head failed":
				current.Status = "failed"
			case "base version unknown":
				old.Version = ""
			case "head version unknown":
				current.Version = ""
			case "version mismatch":
				current.Version = "2"
			case "configuration mismatch":
				current.ConfigSHA256 = strings.Repeat("f", 64)
			case "configuration unknown":
				current.ConfigSHA256 = ""
			}
			current.Findings[0].BaselineState = "unchanged"
			previous := []evidence.Check{old}
			if kind == "base missing" {
				previous = nil
			}
			checks := []evidence.Check{current}
			compareFindings(base, head, previous, checks)
			if checks[0].Baseline == nil || checks[0].Baseline.State != "unavailable" || checks[0].Baseline.Reason == "" || len(checks[0].Baseline.Reason) > 1024 || checks[0].Findings[0].BaselineState != "" {
				t.Fatalf("unavailable baseline was hidden or reused: %+v", checks[0])
			}
			if kind != "base missing" {
				b := checks[0].Baseline
				if b.Revision != base.SHA || b.Status != old.Status || b.Version != old.Version || b.ReportSHA256 != old.ReportSHA256 || b.ConfigSHA256 != old.ConfigSHA256 {
					t.Fatalf("old execution was discarded: %+v", b)
				}
			}
		})
	}
	_, head, _, current := baselineFixtures(t)
	checks := []evidence.Check{current}
	compareFindings(nil, head, nil, checks)
	if checks[0].Baseline == nil || checks[0].Baseline.State != "not_applicable" || checks[0].Baseline.Status != "skipped" {
		t.Fatalf("root baseline invented prior execution: %+v", checks[0])
	}
}
