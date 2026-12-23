// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const validSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint","version":"1.2","rules":[{"id":"R1"}]}},"artifacts":[{"location":{"uri":"src/a.go"}}],"invocations":[{"executionSuccessful":true}],"results":[{"ruleIndex":0,"message":{"text":"check \u65e5\u672c\u8a9e"},"baselineState":"unchanged","suppressions":[{"kind":"inSource"}],"locations":[{"physicalLocation":{"artifactLocation":{"index":0},"region":{"startLine":2,"endLine":4}}},{"physicalLocation":{"artifactLocation":{"uri":"src/b%20file.go"},"region":{"startLine":7}}}]}]},{"tool":{"driver":{"name":"other"}},"results":[]}]}`

func TestFromSARIF(t *testing.T) {
	checks, err := FromSARIF([]byte(validSARIF))
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 2 || checks[0].Tool != "lint" || checks[0].Status != "completed" || checks[1].Status != "unknown" || checks[1].Version != "" {
		t.Fatalf("run identity/status: %+v", checks)
	}
	if len(checks[0].Findings) != 2 {
		t.Fatalf("lost locations: %+v", checks)
	}
	f := checks[0].Findings[0]
	if f.RuleID != "R1" || f.StartLine != 2 || f.EndLine != 4 || f.Level != "warning" || !f.Suppressed || f.BaselineState != "unchanged" || f.Message != "check \u65e5\u672c\u8a9e" {
		t.Fatalf("finding metadata: %+v", f)
	}
	if checks[0].Findings[1].Path != "src/b file.go" || checks[0].Findings[1].EndLine != 7 {
		t.Fatalf("URI/range normalization: %+v", checks[0].Findings[1])
	}
	hash := sha256.Sum256([]byte(validSARIF))
	for _, c := range checks {
		if c.ReportSHA256 != hex.EncodeToString(hash[:]) || c.ConfigSHA256 != "" {
			t.Fatal("invented report/config provenance")
		}
	}
	checks2, err := FromSARIF([]byte(validSARIF + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if checks2[0].ReportSHA256 == checks[0].ReportSHA256 {
		t.Fatal("report hash did not bind exact bytes")
	}
}

func TestSARIFInvocationClaims(t *testing.T) {
	for _, tt := range []struct{ invocations, status string }{
		{"", "unknown"}, {`,"invocations":[]`, "unknown"},
		{`,"invocations":[{}]`, "unknown"},
		{`,"invocations":[{"executionSuccessful":true}]`, "completed"},
		{`,"invocations":[{"executionSuccessful":true},{}]`, "unknown"},
		{`,"invocations":[{},{"executionSuccessful":true}]`, "unknown"},
		{`,"invocations":[{"executionSuccessful":null},{"executionSuccessful":true}]`, "unknown"},
		{`,"invocations":[{"executionSuccessful":false},{"executionSuccessful":true}]`, "failed"},
		{`,"invocations":[{"executionSuccessful":true},{"executionSuccessful":false}]`, "failed"},
		{`,"invocations":[{},{"executionSuccessful":false},{"executionSuccessful":true}]`, "failed"},
	} {
		raw := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}}` + tt.invocations + `,"results":[]}]}`
		checks, err := FromSARIF([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if len(checks) != 1 || checks[0].Status != tt.status {
			t.Fatalf("%s: %+v", raw, checks)
		}
	}
}

func TestSARIFRejectsUnsupportedAndUnsafeData(t *testing.T) {
	for _, p := range []string{"../a.go", "%2e%2e/a.go", "a/%2e%2e/b.go", "%2Fa.go", "file:///tmp/a.go", "https://host/a.go", "C:/a.go", "%43%3A/a.go", "a%5Cb.go", "a%00.go", ".env", "%2eenv", "keys/id_rsa", ".git/config", "nested/%2egit/config", "nested/.GIT/objects/file", "a.go?query", "a.go#fragment", "a.go#", "bad%zz.go"} {
		t.Run(p, func(t *testing.T) {
			raw := strings.Replace(validSARIF, "src/b%20file.go", p, 1)
			if _, err := FromSARIF([]byte(raw)); err == nil {
				t.Fatalf("accepted unsafe URI %q", p)
			}
		})
	}
	for name, raw := range map[string]string{
		"version":                 strings.Replace(validSARIF, "2.1.0", "2.0.0", 1),
		"trailing":                validSARIF + " {}",
		"no runs":                 `{"version":"2.1.0","runs":[]}`,
		"missing tool":            `{"version":"2.1.0","runs":[{}]}`,
		"bad rule index":          strings.Replace(validSARIF, `"ruleIndex":0`, `"ruleIndex":9`, 1),
		"rule disagreement":       strings.Replace(validSARIF, `"ruleIndex":0`, `"ruleId":"R2","ruleIndex":0`, 1),
		"missing rule":            strings.Replace(validSARIF, `"ruleIndex":0,`, ``, 1),
		"negative artifact index": strings.Replace(validSARIF, `"index":0`, `"index":-1`, 1),
		"artifact disagreement":   strings.Replace(validSARIF, `"index":0`, `"uri":"wrong.go","index":0`, 1),
		"indirect artifact":       strings.Replace(validSARIF, `"uri":"src/a.go"`, `"uri":"src/a.go","index":0`, 1),
		"bad range":               strings.Replace(validSARIF, `"endLine":4`, `"endLine":1`, 1),
		"missing message":         strings.Replace(validSARIF, `"message":{"text":"check \u65e5\u672c\u8a9e"}`, `"message":{}`, 1),
		"base map":                strings.Replace(validSARIF, `"uri":"src/b%20file.go"`, `"uri":"src/b.go","uriBaseId":"ROOT"`, 1),
		"external results":        strings.Replace(validSARIF, `"artifacts":`, `"externalPropertyFileReferences":{"results":[{"location":{"uri":"other.sarif"}}]},"artifacts":`, 1),
		"logical only":            strings.Replace(validSARIF, `"physicalLocation":{"artifactLocation":{"uri":"src/b%20file.go"},"region":{"startLine":7}}`, `"logicalLocations":[{"name":"symbol"}]`, 1),
		"no locations":            `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},"results":[{"ruleId":"R","message":{"text":"check"}}]}]}`,
		"oversize":                strings.Repeat(" ", MaxBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := FromSARIF([]byte(raw)); err == nil {
				t.Fatal("accepted invalid/unsupported SARIF")
			}
		})
	}
	for _, state := range []string{"new", "updated", "absent"} {
		checks, err := FromSARIF([]byte(strings.Replace(validSARIF, "unchanged", state, 1)))
		if err != nil || checks[0].Findings[0].BaselineState != state {
			t.Fatalf("baseline %s: %v", state, err)
		}
	}
}

func TestSARIFDirectRuleAndMarkdownFallback(t *testing.T) {
	raw := strings.Replace(validSARIF, `"ruleIndex":0`, `"ruleId":"R1"`, 1)
	raw = strings.Replace(raw, `"text":"check \u65e5\u672c\u8a9e"`, `"markdown":"check **return value**"`, 1)
	checks, err := FromSARIF([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if checks[0].Findings[0].RuleID != "R1" || checks[0].Findings[0].Message != "check **return value**" {
		t.Fatalf("fallback: %+v", checks)
	}
}

func TestSARIFMultilineDiagnostic(t *testing.T) {
	message := "unchecked error:\r\n\tvalue, err := read()\n\treturn value\nhandle err before returning"
	encoded, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(validSARIF, `"text":"check \u65e5\u672c\u8a9e"`, `"text":`+string(encoded), 1)
	checks, err := FromSARIF([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if checks[0].Findings[0].Message != message {
		t.Fatal("SARIF changed the multiline diagnostic")
	}
	b, err := New(baseSHA, headSHA, checks)
	if err != nil {
		t.Fatal(err)
	}
	context := b.Context([]string{"src/a.go"}, 12288)
	var rendered struct {
		Checks []struct {
			Findings []Finding `json:"findings"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(context), &rendered); err != nil {
		t.Fatal(err)
	}
	if len(rendered.Checks) != 2 || len(rendered.Checks[0].Findings) != 1 || rendered.Checks[0].Findings[0].Message != message {
		t.Fatalf("context lost multiline diagnostic: %s", context)
	}
}

func TestSemgrepSARIFInteroperability(t *testing.T) {
	fixture, err := os.ReadFile("testdata/semgrep-1.190.0.sarif")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, raw, version, level string }{
		{"actual shape", string(fixture), "1.190.0", "warning"},
		{"default error", strings.Replace(string(fixture), `"level": "warning"`, `"level": "error"`, 1), "1.190.0", "error"},
		{"explicit override", strings.Replace(strings.Replace(string(fixture), `"level": "warning"`, `"level": "error"`, 1), `"ruleId": "fixture-print"`, `"ruleId": "fixture-print", "level": "note"`, 1), "1.190.0", "note"},
		{"index default", strings.Replace(strings.Replace(string(fixture), `"level": "warning"`, `"level": "error"`, 1), `"ruleId": "fixture-print"`, `"ruleIndex": 0`, 1), "1.190.0", "error"},
		{"native version preferred", strings.Replace(string(fixture), `"semanticVersion": "1.190.0"`, `"version": "native-build", "semanticVersion": "1.190.0"`, 1), "native-build", "warning"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checks, err := FromSARIF([]byte(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			if len(checks) != 1 || checks[0].Tool != "Semgrep OSS" || checks[0].Version != tt.version || checks[0].Status != "completed" || checks[0].ConfigSHA256 != "" || len(checks[0].Findings) != 1 {
				t.Fatalf("changed driver claims: %+v", checks)
			}
			f := checks[0].Findings[0]
			if f.RuleID != "fixture-print" || f.Path != "sample.py" || f.Level != tt.level || f.Message != "Fixture print diagnostic" || f.StartLine != 1 || f.EndLine != 1 {
				t.Fatalf("changed Semgrep finding: %+v", f)
			}
			hash := sha256.Sum256([]byte(tt.raw))
			if checks[0].ReportSHA256 != hex.EncodeToString(hash[:]) {
				t.Fatal("report hash lost exact fixture bytes")
			}
		})
	}
	for _, tt := range []struct{ name, raw string }{
		{"other base", strings.Replace(string(fixture), "%SRCROOT%", "OTHER", 1)},
		{"lowercase marker", strings.Replace(string(fixture), "%SRCROOT%", "%srcroot%", 1)},
		{"declared mapping", strings.Replace(string(fixture), `"results":`, `"originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///workspace/"}}, "results":`, 1)},
		{"relative declared mapping", strings.Replace(string(fixture), `"results":`, `"originalUriBaseIds": {"%SRCROOT%": {"uri": "src/"}}, "results":`, 1)},
		{"invalid default", strings.Replace(string(fixture), `"level": "warning"`, `"level": "critical"`, 1)},
		{"oversize semantic version", strings.Replace(string(fixture), "1.190.0", strings.Repeat("x", 129), 1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := FromSARIF([]byte(tt.raw)); err == nil {
				t.Fatal("accepted unsupported metadata")
			}
		})
	}
	for _, p := range []string{"../sample.py", "%2e%2e/sample.py", "/sample.py", "file:///workspace/sample.py", "https://example.com/sample.py", "C:/sample.py", "%2egit/config", ".env", ""} {
		t.Run("root marker unsafe URI "+p, func(t *testing.T) {
			raw := strings.Replace(string(fixture), `"uri": "sample.py"`, `"uri": "`+p+`"`, 1)
			if _, err := FromSARIF([]byte(raw)); err == nil {
				t.Fatal("root marker bypassed relative path admission")
			}
		})
	}
}

func TestSARIFRelatedSourceLocations(t *testing.T) {
	raw := strings.Replace(validSARIF, `"baselineState":"unchanged"`, `"relatedLocations":[{"physicalLocation":{"artifactLocation":{"uri":"src/related.go"},"region":{"startLine":10,"endLine":12}}}],"baselineState":"unchanged"`, 1)
	checks, err := FromSARIF([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range checks[0].Findings {
		if len(f.Related) != 1 || f.Related[0].Path != "src/related.go" || f.Related[0].EndLine != 12 {
			t.Fatalf("lost related source: %+v", f)
		}
	}
	unsafe := strings.Replace(raw, "src/related.go", ".env", 1)
	if _, err := FromSARIF([]byte(unsafe)); err == nil {
		t.Fatal("related secret bypassed path admission")
	}
}
