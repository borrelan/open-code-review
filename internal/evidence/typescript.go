// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var typeScriptDiagnostic = regexp.MustCompile(`^(.+)\(([0-9]+),([0-9]+)\): error (TS[0-9]+): (.*)$`)

// NormalizeTypeScript parses tsc's unpretty source diagnostics. Only the captured
// filename is mapped; unlocated output remains private operator Details.
func NormalizeTypeScript(raw []byte, mapPath func(string) (string, error)) ([]Check, error) {
	if len(raw) > MaxBytes || !utf8.Valid(raw) {
		return nil, errors.New("TypeScript report must be UTF-8 within 8 MiB")
	}
	h := sha256.Sum256(raw)
	c := Check{Tool: "tsc", Category: "types", ReportSHA256: hex.EncodeToString(h[:]), Status: "unknown", Findings: []Finding{}}
	var unlocated []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		parts := typeScriptDiagnostic.FindStringSubmatch(line)
		if parts == nil {
			if !text(line, MaxBytes, true) {
				return nil, errors.New("TypeScript unlocated output contains invalid controls")
			}
			unlocated = append(unlocated, line)
			continue
		}
		lineNumber, err := strconv.Atoi(parts[2])
		if err != nil || lineNumber < 1 {
			return nil, errors.New("invalid TypeScript source line")
		}
		column, err := strconv.Atoi(parts[3])
		if err != nil || column < 1 {
			return nil, errors.New("invalid TypeScript source column")
		}
		p := parts[1]
		if mapPath != nil {
			p, err = mapPath(p)
			if err != nil {
				return nil, err
			}
		}
		f := Finding{RuleID: parts[4], Path: p, StartLine: lineNumber, EndLine: lineNumber, Level: "error", Message: parts[5]}
		if err := validateFinding(f); err != nil {
			return nil, err
		}
		c.Findings = append(c.Findings, f)
		if len(c.Findings) > maxFindings {
			return nil, errors.New("TypeScript report exceeds 10000 findings")
		}
	}
	c.Details = strings.Join(unlocated, "\n")
	if len(c.Details) > 16<<10 {
		const omitted = "\n[Additional unlocated output omitted.]"
		c.Details = c.Details[:(16<<10)-len(omitted)]
		for !utf8.ValidString(c.Details) {
			c.Details = c.Details[:len(c.Details)-1]
		}
		c.Details += omitted
	}
	if err := validateChecks([]Check{c}); err != nil {
		return nil, err
	}
	return (&Bundle{SchemaVersion: schemaVersion, Checks: []Check{c}}).canonical().Checks, nil
}
