// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// NormalizeReport imports supported native report shapes. It never infers an
// execution outcome from a report or turns unstructured console output into a
// finding. The execution owner supplies status, version and scope separately.
func NormalizeReport(format string, raw []byte) ([]Check, error) {
	if len(raw) > MaxBytes {
		return nil, errors.New("report exceeds 8 MiB")
	}
	if format == "sarif" {
		return FromSARIF(raw)
	}
	if format == "tsc" {
		return NormalizeTypeScript(raw, nil)
	}
	h := sha256.Sum256(raw)
	c := Check{Tool: format, ReportSHA256: hex.EncodeToString(h[:]), Status: "unknown", Findings: []Finding{}}
	var err error
	if format != "status" && (!utf8.Valid(raw) || (format != "cargo" && !json.Valid(raw))) {
		return nil, errors.New("report must contain one valid UTF-8 JSON value")
	}
	switch format {
	case "jscpd":
		c.Category = "duplication"
		c.Findings, err = normalizeJSCPD(raw)
	case "eslint":
		c.Category = "smells"
		c.Findings, err = normalizeESLint(raw)
	case "dependency-cruiser":
		c.Category = "architecture"
		c.Findings, err = normalizeDependencies(raw)
	case "knip":
		c.Category = "unused"
		c.Findings, err = normalizeKnip(raw)
	case "ruff":
		c.Category = "smells"
		c.Findings, err = normalizeRuff(raw)
	case "cargo":
		c.Category = "types"
		c.Findings, c.Details, err = normalizeCargo(raw)
	case "status":
	default:
		return nil, errors.New("unsupported report format")
	}
	if err != nil {
		return nil, fmt.Errorf("%s report: %w", format, err)
	}
	if err := validateChecks([]Check{c}); err != nil {
		return nil, err
	}
	return (&Bundle{SchemaVersion: schemaVersion, Checks: []Check{c}}).canonical().Checks, nil
}

type ruffPosition struct {
	Row    int `json:"row"`
	Column int `json:"column"`
}

func normalizeRuff(raw []byte) ([]Finding, error) {
	var report *[]struct {
		Filename    string        `json:"filename"`
		Code        string        `json:"code"`
		Name        string        `json:"name"`
		Severity    string        `json:"severity"`
		Message     string        `json:"message"`
		Location    *ruffPosition `json:"location"`
		EndLocation *ruffPosition `json:"end_location"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, err
	}
	if report == nil {
		return nil, errors.New("expected Ruff diagnostic array")
	}
	var findings []Finding
	for _, m := range *report {
		if m.Location == nil || m.EndLocation == nil || m.Location.Column < 1 || m.EndLocation.Column < 1 {
			return nil, errors.New("unsupported unlocated Ruff diagnostic")
		}
		rule := m.Code
		if rule == "" {
			rule = m.Name
		}
		level := "error"
		switch m.Severity {
		case "", "error":
		case "warning":
			level = "warning"
		case "info":
			level = "note"
		default:
			return nil, errors.New("unsupported Ruff severity")
		}
		findings = append(findings, Finding{RuleID: rule, Path: m.Filename, StartLine: m.Location.Row, EndLine: m.EndLocation.Row, Level: level, Message: m.Message})
	}
	return findings, nil
}

type cargoDiagnostic struct {
	Message string `json:"message"`
	Level   string `json:"level"`
	Code    *struct {
		Code string `json:"code"`
	} `json:"code"`
	Spans *[]struct {
		FileName  string `json:"file_name"`
		LineStart int    `json:"line_start"`
		LineEnd   int    `json:"line_end"`
		IsPrimary bool   `json:"is_primary"`
	} `json:"spans"`
}

func normalizeCargo(raw []byte) ([]Finding, string, error) {
	var findings []Finding
	var details []string
	detailsBytes := 0
	seen := false
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event struct {
			Reason  string           `json:"reason"`
			Message *cargoDiagnostic `json:"message"`
			Success *bool            `json:"success"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			return nil, "", errors.New("Cargo report requires one JSON object per line")
		}
		seen = true
		switch event.Reason {
		case "compiler-artifact", "build-script-executed":
			continue
		case "build-finished":
			if event.Success == nil {
				return nil, "", errors.New("missing Cargo build result")
			}
			continue
		case "compiler-message":
		default:
			return nil, "", errors.New("unsupported Cargo message reason")
		}
		m := event.Message
		if m == nil || m.Spans == nil || !text(m.Message, 4096, true) || strings.TrimSpace(m.Message) == "" {
			return nil, "", errors.New("invalid compiler diagnostic")
		}
		level := ""
		switch m.Level {
		case "error", "error: internal compiler error":
			level = "error"
		case "warning":
			level = "warning"
		case "note", "help", "failure-note":
			level = "note"
		default:
			return nil, "", errors.New("unsupported compiler diagnostic level")
		}
		rule := "rustc." + m.Level
		if m.Code != nil {
			rule = m.Code.Code
			if rule == "" {
				return nil, "", errors.New("empty compiler diagnostic code")
			}
		}
		if len(*m.Spans) == 0 {
			excerpt := m.Level + ": " + m.Message
			if detailsBytes+len(excerpt)+1 > 16<<10 {
				return nil, "", errors.New("compiler diagnostic details exceed 16 KiB")
			}
			details = append(details, excerpt)
			detailsBytes += len(excerpt) + 1
			continue
		}
		primary := 0
		for _, span := range *m.Spans {
			if !span.IsPrimary {
				continue
			}
			primary++
			findings = append(findings, Finding{RuleID: rule, Path: span.FileName, StartLine: span.LineStart, EndLine: span.LineEnd, Level: level, Message: m.Message})
			if len(findings) > maxFindings {
				return nil, "", errors.New("too many compiler diagnostics")
			}
		}
		if primary == 0 {
			return nil, "", errors.New("compiler diagnostic has spans but no primary source")
		}
	}
	if !seen {
		return nil, "", errors.New("Cargo report contains no JSON messages")
	}
	return findings, strings.Join(details, "\n"), nil
}

type cloneLocation struct {
	Name  string `json:"name"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

func normalizeJSCPD(raw []byte) ([]Finding, error) {
	var report struct {
		Duplicates *[]struct {
			FirstFile  cloneLocation `json:"firstFile"`
			SecondFile cloneLocation `json:"secondFile"`
			IsNew      *bool         `json:"isNew"`
		} `json:"duplicates"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, err
	}
	if report.Duplicates == nil {
		return nil, errors.New("missing duplicates array")
	}
	if len(*report.Duplicates) > maxFindings {
		return nil, errors.New("too many clones")
	}
	var findings []Finding
	for _, clone := range *report.Duplicates {
		state := ""
		if clone.IsNew != nil && *clone.IsNew {
			state = "new"
		}
		findings = append(findings, Finding{RuleID: "duplicate-code", Path: clone.FirstFile.Name, StartLine: clone.FirstFile.Start, EndLine: clone.FirstFile.End, Level: "warning", Message: "Duplicate code reported between these source ranges.", BaselineState: state, Related: []Location{{Path: clone.SecondFile.Name, StartLine: clone.SecondFile.Start, EndLine: clone.SecondFile.End}}})
	}
	return findings, nil
}

type eslintMessage struct {
	RuleID   *string `json:"ruleId"`
	Fatal    bool    `json:"fatal"`
	Severity int     `json:"severity"`
	Message  string  `json:"message"`
	Line     int     `json:"line"`
	EndLine  *int    `json:"endLine"`
}

func normalizeESLint(raw []byte) ([]Finding, error) {
	var report *[]struct {
		FilePath           string           `json:"filePath"`
		Messages           *[]eslintMessage `json:"messages"`
		SuppressedMessages []eslintMessage  `json:"suppressedMessages"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, err
	}
	if report == nil {
		return nil, errors.New("expected ESLint results array")
	}
	var findings []Finding
	for _, file := range *report {
		if !safePath(file.FilePath) || file.Messages == nil {
			return nil, errors.New("invalid file path or missing messages")
		}
		for group, messages := range [][]eslintMessage{*file.Messages, file.SuppressedMessages} {
			for _, m := range messages {
				rule := ""
				if m.RuleID != nil {
					rule = *m.RuleID
				}
				if rule == "" && m.Fatal {
					rule = "eslint.fatal"
				}
				level := ""
				switch m.Severity {
				case 1:
					level = "warning"
				case 2:
					level = "error"
				default:
					return nil, errors.New("invalid message severity")
				}
				end := m.Line
				if m.EndLine != nil {
					end = *m.EndLine
				}
				findings = append(findings, Finding{RuleID: rule, Path: file.FilePath, StartLine: m.Line, EndLine: end, Level: level, Message: m.Message, Suppressed: group == 1})
			}
		}
	}
	return findings, nil
}

func normalizeDependencies(raw []byte) ([]Finding, error) {
	var report struct {
		Summary *struct {
			Violations *[]struct {
				From string `json:"from"`
				To   string `json:"to"`
				Rule struct {
					Name     string `json:"name"`
					Severity string `json:"severity"`
				} `json:"rule"`
			} `json:"violations"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, err
	}
	if report.Summary == nil || report.Summary.Violations == nil {
		return nil, errors.New("missing summary.violations")
	}
	var findings []Finding
	for _, v := range *report.Summary.Violations {
		level := v.Rule.Severity
		switch level {
		case "warn":
			level = "warning"
		case "info":
			level = "note"
		case "ignore":
			level = "none"
		}
		findings = append(findings, Finding{RuleID: v.Rule.Name, Path: v.From, StartLine: 1, EndLine: 1, Level: level, Message: "Dependency rule violation: " + v.Rule.Name + ".", Related: []Location{{Path: v.To, StartLine: 1, EndLine: 1}}})
	}
	return findings, nil
}

type knipItem struct {
	Name string `json:"name"`
	Line *int   `json:"line"`
}

func normalizeKnip(raw []byte) ([]Finding, error) {
	var report struct {
		Files      *[]string                     `json:"files"`
		Issues     *[]map[string]json.RawMessage `json:"issues"`
		Suppressed []map[string]json.RawMessage  `json:"suppressed"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, err
	}
	if report.Issues == nil {
		return nil, errors.New("missing issues array")
	}
	var findings []Finding
	if report.Files != nil {
		for _, p := range *report.Files {
			findings = append(findings, Finding{RuleID: "files", Path: p, StartLine: 1, EndLine: 1, Level: "warning", Message: "Unused file reported by Knip."})
		}
	}
	for group, rows := range [][]map[string]json.RawMessage{*report.Issues, report.Suppressed} {
		for _, row := range rows {
			var file string
			if err := json.Unmarshal(row["file"], &file); err != nil || !safePath(file) {
				return nil, errors.New("invalid issue file")
			}
			for kind, rawItems := range row {
				if kind == "file" || kind == "owners" {
					continue
				}
				var items []knipItem
				switch kind {
				case "dependencies", "devDependencies", "optionalPeerDependencies", "unlisted", "binaries", "unresolved", "exports", "types", "nsExports", "nsTypes", "catalog", "catalogReferences", "namespaceMembers", "subpaths", "files":
					if err := json.Unmarshal(rawItems, &items); err != nil {
						return nil, err
					}
				case "duplicates", "cycles":
					var groups [][]knipItem
					if err := json.Unmarshal(rawItems, &groups); err != nil {
						return nil, err
					}
					for _, g := range groups {
						items = append(items, g...)
					}
				case "enumMembers", "classMembers":
					if err := json.Unmarshal(rawItems, &items); err != nil {
						var groups map[string][]knipItem
						if err := json.Unmarshal(rawItems, &groups); err != nil {
							return nil, err
						}
						for _, g := range groups {
							items = append(items, g...)
						}
					}
				default:
					return nil, fmt.Errorf("unsupported Knip issue kind %q", kind)
				}
				for _, item := range items {
					if !text(item.Name, 256, false) || strings.TrimSpace(item.Name) == "" {
						return nil, errors.New("invalid Knip issue name")
					}
					line := 1
					if item.Line != nil {
						line = *item.Line
					}
					findings = append(findings, Finding{RuleID: kind, Path: file, StartLine: line, EndLine: line, Level: "warning", Message: "Knip " + kind + ": " + item.Name, Suppressed: group == 1})
				}
			}
		}
	}
	return findings, nil
}
