// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"

	"github.com/alibaba/open-code-review/internal/evidence"
)

func compareFindings(base, head *snapshot, old, current []evidence.Check) {
	for i := range current {
		check := &current[i]
		check.Baseline = &evidence.Baseline{Status: "skipped", State: "not_applicable", Reason: "No comparison base exists for this root commit."}
		for j := range check.Findings {
			check.Findings[j].BaselineState = ""
		}
		if base == nil {
			continue
		}
		check.Baseline = &evidence.Baseline{Revision: base.SHA, Status: "unavailable", State: "unavailable", Reason: "No matching check was produced for the comparison base."}
		for _, previous := range old {
			if previous.ID != check.ID || previous.Tool != check.Tool || previous.Category != check.Category {
				continue
			}
			b := check.Baseline
			b.Status = previous.Status
			b.Version = previous.Version
			b.ConfigSHA256 = previous.ConfigSHA256
			b.ReportSHA256 = previous.ReportSHA256
			switch {
			case previous.Status != "completed":
				b.Reason = "Baseline check did not complete; recorded status: " + previous.Status + "."
			case check.Status != "completed":
				b.Reason = "Head check did not complete; baseline comparison is unavailable."
			case check.ConfigSHA256 == "" || previous.ConfigSHA256 == "":
				b.Reason = "Execution configuration identity is unknown."
			case previous.ConfigSHA256 != check.ConfigSHA256:
				b.Reason = "Base and head execution configuration identities differ."
			case previous.Version == "" || previous.Version == "unknown" || check.Version == "" || check.Version == "unknown":
				b.Reason = "Base or head tool version is unknown."
			case previous.Version != check.Version:
				b.Reason = "Base and head tool versions differ."
			default:
				b.State = "comparable"
				b.Reason = "Both checks completed with identical tool versions and execution configuration."
			}
			if b.State != "comparable" {
				break
			}
			fingerprints := map[string][]findingRisk{}
			complete := true
			for _, finding := range previous.Findings {
				key, ok := findingFingerprint(base, finding)
				if !ok {
					complete = false
					break
				}
				fingerprints[key] = append(fingerprints[key], findingRisk{finding.Level, finding.Suppressed})
			}
			keys := make([]string, len(check.Findings))
			for j, finding := range check.Findings {
				key, ok := findingFingerprint(head, finding)
				if !ok {
					complete = false
					break
				}
				keys[j] = key
			}
			if !complete {
				b.State = "unavailable"
				b.Reason = "A reported source span could not be verified against the immutable exports."
				break
			}
			consume := func(key string, match func(findingRisk) bool) bool {
				for j, risk := range fingerprints[key] {
					if match(risk) {
						rows := fingerprints[key]
						fingerprints[key] = append(rows[:j], rows[j+1:]...)
						return true
					}
				}
				return false
			}
			var pending []int
			for j, finding := range check.Findings {
				risk := findingRisk{finding.Level, finding.Suppressed}
				if consume(keys[j], func(old findingRisk) bool { return old == risk }) {
					check.Findings[j].BaselineState = "unchanged"
				} else {
					pending = append(pending, j)
				}
			}
			// Resolve exact duplicates first, then preserve non-escalating matches
			// before assigning regressions to the remaining underlying findings.
			sort.SliceStable(pending, func(i, j int) bool {
				a, c := check.Findings[pending[i]], check.Findings[pending[j]]
				if a.Suppressed != c.Suppressed {
					return !a.Suppressed
				}
				return severityRank(a.Level) > severityRank(c.Level)
			})
			for _, j := range pending {
				risk := findingRisk{check.Findings[j].Level, check.Findings[j].Suppressed}
				if consume(keys[j], func(old findingRisk) bool { return !riskEscalated(old, risk) }) {
					check.Findings[j].BaselineState = "unchanged"
				}
			}
			for _, j := range pending {
				if check.Findings[j].BaselineState != "" {
					continue
				}
				if consume(keys[j], func(findingRisk) bool { return true }) {
					check.Findings[j].BaselineState = "updated"
				} else {
					check.Findings[j].BaselineState = "new"
				}
			}
			break
		}
	}
}

type findingRisk struct {
	level      string
	suppressed bool
}

func severityRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warning":
		return 2
	case "note":
		return 1
	default:
		return 0
	}
}
func riskEscalated(old, current findingRisk) bool {
	return severityRank(current.level) > severityRank(old.level) || old.suppressed && !current.suppressed
}

func findingFingerprint(source *snapshot, finding evidence.Finding) (string, bool) {
	type span struct {
		Path    string
		Content []byte
	}
	identity := struct {
		Rule, Path, Message string
		Spans               []span
	}{Rule: finding.RuleID, Path: finding.Path, Message: finding.Message}
	locations := append([]evidence.Location{{Path: finding.Path, StartLine: finding.StartLine, EndLine: finding.EndLine}}, finding.Related...)
	for _, location := range locations {
		if _, ok := source.Files[location.Path]; !ok || location.StartLine < 1 || location.EndLine < location.StartLine {
			return "", false
		}
		raw, err := os.ReadFile(filepath.Join(source.Dir, filepath.FromSlash(location.Path)))
		if err != nil || len(raw) > maxFileBytes {
			return "", false
		}
		lines := bytes.SplitAfter(raw, []byte{'\n'})
		if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
			lines = lines[:len(lines)-1]
		}
		if location.EndLine > len(lines) {
			return "", false
		}
		identity.Spans = append(identity.Spans, span{location.Path, bytes.Join(lines[location.StartLine-1:location.EndLine], nil)})
	}
	raw, err := json.Marshal(identity)
	if err != nil {
		return "", false
	}
	return digest(raw), true
}
