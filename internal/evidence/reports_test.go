// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"strings"
	"testing"
)

func TestNativeReports(t *testing.T) {
	for _, tt := range []struct {
		format, raw, category string
		count                 int
	}{
		{"jscpd", `{"duplicates":[{"format":"javascript","lines":4,"firstFile":{"name":"src/a.js","start":2,"end":5},"secondFile":{"name":"src/b.js","start":6,"end":9}}]}`, "duplication", 1},
		{"eslint", `[{"filePath":"src/a.js","messages":[{"ruleId":"no-unused-vars","severity":2,"message":"Unused binding.","line":2,"endLine":2}]}]`, "smells", 1},
		{"eslint", `[{"filePath":"src/a.js","messages":[{"ruleId":null,"fatal":true,"severity":2,"message":"Parsing error.","line":2}]}]`, "smells", 1},
		{"dependency-cruiser", `{"modules":[],"summary":{"violations":[{"from":"src/a.js","to":"src/b.js","rule":{"name":"no-cycle","severity":"error"}}]}}`, "architecture", 1},
		{"knip", `{"files":["src/unused.ts"],"issues":[{"file":"src/a.ts","exports":[{"name":"unused","line":3,"col":1}]}]}`, "unused", 2},
		{"knip", `{"issues":[{"file":"src/a.ts","exports":[{"name":"unused","line":3}]}],"suppressed":[{"file":"src/b.ts","types":[{"name":"OldType","line":1}]}]}`, "unused", 2},
	} {
		t.Run(tt.format+tt.raw[:min(18, len(tt.raw))], func(t *testing.T) {
			checks, err := NormalizeReport(tt.format, []byte(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			if len(checks) != 1 || len(checks[0].Findings) != tt.count || checks[0].Category != tt.category || checks[0].Status != "unknown" || checks[0].Version != "" {
				t.Fatalf("invented execution/version or lost findings: %+v", checks)
			}
			if tt.format == "jscpd" || tt.format == "dependency-cruiser" {
				if len(checks[0].Findings[0].Related) != 1 || checks[0].Findings[0].Related[0].Path != "src/b.js" {
					t.Fatal("cross-file relation lost")
				}
			}
		})
	}
}

func TestNativeEmptyAndInvalidReports(t *testing.T) {
	for format, empty := range map[string]string{"jscpd": `{"duplicates":[]}`, "eslint": `[]`, "dependency-cruiser": `{"summary":{"violations":[]}}`, "knip": `{"files":[],"issues":[]}`, "status": `{"status":"failed"}`} {
		checks, err := NormalizeReport(format, []byte(empty))
		if err != nil || len(checks) != 1 || len(checks[0].Findings) != 0 {
			t.Fatalf("%s empty: %+v %v", format, checks, err)
		}
		if checks[0].Status != "unknown" {
			t.Fatal("parser trusted status instead of execution owner")
		}
	}
	for _, tt := range []struct{ format, raw string }{
		{"jscpd", `{}`}, {"knip", `{}`}, {"dependency-cruiser", `{}`}, {"eslint", `{}`}, {"eslint", `null`},
		{"eslint", `[{"filePath":"/private/a.js","messages":[]}]`},
		{"eslint", `[{"filePath":"src/a.js","messages":[{"severity":3,"ruleId":"rule","message":"bad","line":1}]}]`},
		{"jscpd", `{"duplicates":[{"firstFile":{"name":"src/a.js","start":1,"end":3},"secondFile":{"name":".env","start":1,"end":3}}]}`},
		{"knip", `{"files":["../private.ts"],"issues":[]}`}, {"knip", `{"files":[],"issues":[{"file":"src/a.ts","futureIssues":[{"name":"x"}]}]}`},
		{"dependency-cruiser", `{"summary":{"violations":[{"from":"src/a.js","to":".git/config","rule":{"name":"x","severity":"error"}}]}}`},
		{"eslint", `[] {}`}, {"eslint", strings.Repeat(" ", MaxBytes+1)}, {"unknown", `{}`},
	} {
		if _, err := NormalizeReport(tt.format, []byte(tt.raw)); err == nil {
			t.Fatalf("accepted malformed/unsafe %s: %s", tt.format, tt.raw[:min(100, len(tt.raw))])
		}
	}
	checks, err := NormalizeReport("status", []byte("compiler: fatal error at private path"))
	if err != nil || len(checks[0].Findings) != 0 || checks[0].Status != "unknown" {
		t.Fatalf("console output became findings: %+v %v", checks, err)
	}
}

func TestMultipleCloneLocationsAndBaselineClaims(t *testing.T) {
	raw := `{"duplicates":[{"isNew":true,"firstFile":{"name":"src/a.js","start":1,"end":4},"secondFile":{"name":"src/b.js","start":3,"end":6}},{"isNew":false,"firstFile":{"name":"src/a.js","start":1,"end":4},"secondFile":{"name":"src/c.js","start":8,"end":11}}]}`
	checks, err := NormalizeReport("jscpd", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(checks[0].Findings) != 2 {
		t.Fatal("lost clone pair")
	}
	states := make(map[string]string)
	for _, f := range checks[0].Findings {
		if len(f.Related) != 1 {
			t.Fatal("lost paired clone location")
		}
		states[f.Related[0].Path] = f.BaselineState
	}
	if states["src/b.js"] != "new" || states["src/c.js"] != "" {
		t.Fatal("invented a baseline from isNew=false without baseline provenance")
	}
}

func TestRuffAndCargoReports(t *testing.T) {
	ruff := `[{"filename":"src/main.py","code":"F401","message":"Unused import.","location":{"row":2,"column":1},"end_location":{"row":2,"column":4}}]`
	checks, err := NormalizeReport("ruff", []byte(ruff))
	if err != nil || len(checks[0].Findings) != 1 || checks[0].Findings[0].Path != "src/main.py" || checks[0].Findings[0].RuleID != "F401" || checks[0].Findings[0].StartLine != 2 {
		t.Fatalf("Ruff: %+v %v", checks, err)
	}
	cargo := `{"reason":"compiler-message","message":{"code":{"code":"E0308"},"level":"error","message":"Mismatched types.","spans":[{"file_name":"src/a.rs","line_start":3,"line_end":4,"is_primary":true},{"file_name":"src/b.rs","line_start":5,"line_end":5,"is_primary":true}]}}` + "\n" + `{"reason":"compiler-message","message":{"code":null,"level":"error","message":"aborting due to previous error","spans":[]}}` + "\n" + `{"reason":"build-finished","success":false}` + "\n"
	checks, err = NormalizeReport("cargo", []byte(cargo))
	if err != nil || len(checks[0].Findings) != 2 || checks[0].Status != "unknown" || !strings.Contains(checks[0].Details, "aborting due") {
		t.Fatalf("Cargo: %+v %v", checks, err)
	}
	for _, f := range checks[0].Findings {
		if f.RuleID != "E0308" || f.Level != "error" {
			t.Fatal("lost compiler code or severity")
		}
	}
	for _, tt := range []struct{ format, raw string }{
		{"ruff", `{}`}, {"ruff", `[{"filename":null,"code":"F401","message":"bad","location":null,"end_location":null}]`},
		{"ruff", strings.Replace(ruff, "src/main.py", ".env", 1)},
		{"cargo", `{"reason":"future-event"}`}, {"cargo", `{"reason":"compiler-message","message":null}`},
		{"cargo", strings.Replace(cargo, "src/a.rs", "../secret.rs", 1)}, {"cargo", cargo + "not-json\n"},
		{"cargo", strings.Replace(cargo, `"level":"error"`, `"level":"future"`, 1)},
	} {
		if _, err := NormalizeReport(tt.format, []byte(tt.raw)); err == nil {
			t.Fatalf("accepted unsupported %s shape", tt.format)
		}
	}
	for format, raw := range map[string]string{"ruff": `[]`, "cargo": `{"reason":"build-finished","success":true}`} {
		checks, err := NormalizeReport(format, []byte(raw))
		if err != nil || len(checks[0].Findings) != 0 || checks[0].Status != "unknown" {
			t.Fatalf("%s empty: %+v %v", format, checks, err)
		}
	}
}
