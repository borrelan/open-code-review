// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/evidence"
)

const sandboxMessage = "Keep /workspace/message and file:///workspace/message unchanged."

func TestSandboxNativeReportPathsAndOriginalDigest(t *testing.T) {
	for _, tc := range []struct {
		format, raw string
		paths       []string
		related     string
	}{
		{"eslint", `[{"filePath":"/workspace/src/a.js","messages":[{"ruleId":"no-unused-vars","severity":2,"message":"` + sandboxMessage + `","line":2}]}]`, []string{"src/a.js"}, ""},
		{"ruff", `[{"filename":"file:///workspace/src/a.py","code":"F401","message":"` + sandboxMessage + `","location":{"row":2,"column":1},"end_location":{"row":2,"column":4}}]`, []string{"src/a.py"}, ""},
		{"jscpd", `{"duplicates":[{"firstFile":{"name":"/workspace/src/a.js","start":1,"end":4},"secondFile":{"name":"file:///workspace/src/b.js","start":3,"end":6}}]}`, []string{"src/a.js"}, "src/b.js"},
		{"knip", `{"files":["/workspace/src/unused.ts"],"issues":[{"file":"file:///workspace/src/a.ts","exports":[{"name":"unused","line":2}]}],"suppressed":[{"file":"src/b.ts","types":[{"name":"OldType","line":1}]}]}`, []string{"src/a.ts", "src/b.ts", "src/unused.ts"}, ""},
		{"dependency-cruiser", `{"modules":[],"summary":{"violations":[{"from":"/workspace/src/a.js","to":"file:///workspace/src/b.js","rule":{"name":"no-cycle","severity":"error"}}]}}`, []string{"src/a.js"}, "src/b.js"},
		{"cargo", `{"reason":"compiler-message","message":{"message":"` + sandboxMessage + `","level":"warning","code":{"code":"clippy::needless_return"},"spans":[{"file_name":"/workspace/src/a.rs","line_start":2,"line_end":2,"is_primary":true},{"file_name":"file:///workspace/src/b.rs","line_start":3,"line_end":3,"is_primary":false}]}}` + "\n" + `{"reason":"build-finished","success":true}`, []string{"src/a.rs"}, ""},
	} {
		t.Run(tc.format, func(t *testing.T) {
			original := []byte(tc.raw)
			checks, err := normalizeSandboxReport(tc.format, original)
			if err != nil {
				t.Fatal(err)
			}
			if len(checks) != 1 || len(checks[0].Findings) != len(tc.paths) || checks[0].ReportSHA256 != digest(original) {
				t.Fatalf("lost source provenance or findings: %+v", checks)
			}
			actual := map[string]bool{}
			for _, f := range checks[0].Findings {
				actual[f.Path] = true
				if tc.format == "eslint" || tc.format == "ruff" || tc.format == "cargo" {
					if f.Message != sandboxMessage {
						t.Fatalf("message text was rewritten: %q", f.Message)
					}
				}
			}
			for _, p := range tc.paths {
				if !actual[p] {
					t.Fatalf("missing rebased path %q in %+v", p, checks[0].Findings)
				}
			}
			if tc.related != "" && (len(checks[0].Findings[0].Related) != 1 || checks[0].Findings[0].Related[0].Path != tc.related) {
				t.Fatal("related location was lost or not rebased")
			}
			if string(original) != tc.raw {
				t.Fatal("adapter mutated the original report buffer")
			}
			relative := strings.ReplaceAll(strings.ReplaceAll(tc.raw, "file:///workspace/", ""), "/workspace/", "")
			if _, err := normalizeSandboxReport(tc.format, []byte(relative)); err != nil {
				t.Fatalf("safe relative report stopped working: %v", err)
			}
		})
	}
}

func sandboxSARIF(uri, base string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"native","version":"1"}},` + base + `"artifacts":[{"location":{"uri":` + strconvQuote(uri) + `,"uriBaseId":"ROOT"}}],"results":[{"ruleId":"R1","message":{"text":` + strconvQuote(sandboxMessage) + `},"locations":[{"physicalLocation":{"artifactLocation":{"index":0},"region":{"startLine":2}}}],"relatedLocations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///workspace/src/b%20file.go","uriBaseId":"ROOT"},"region":{"startLine":3}}}]}]}]}`
}

func TestSandboxSARIFRebasesOnlyExactDeclaredRoot(t *testing.T) {
	for _, root := range []string{"file:///workspace/", "/workspace/"} {
		raw := sandboxSARIF("/workspace/src/a%20file.go", `"originalUriBaseIds":{"ROOT":{"uri":`+strconvQuote(root)+`}},`)
		if _, err := evidence.FromSARIF([]byte(raw)); err == nil {
			t.Fatal("canonical importer unexpectedly accepted an absolute declared mapping")
		}
		checks, err := normalizeSandboxReport("sarif", []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		f := checks[0].Findings[0]
		if f.Path != "src/a file.go" || f.Message != sandboxMessage || len(f.Related) != 1 || f.Related[0].Path != "src/b file.go" || checks[0].ReportSHA256 != digest([]byte(raw)) {
			t.Fatalf("SARIF mapping/provenance changed: %+v", checks)
		}
	}
	for _, root := range []string{"file:///elsewhere/", "/workspace2/", "file://host/workspace/", "file:///workspace/?q", "file:///workspace/#f"} {
		raw := sandboxSARIF("src/a.go", `"originalUriBaseIds":{"ROOT":{"uri":`+strconvQuote(root)+`}},`)
		if _, err := normalizeSandboxReport("sarif", []byte(raw)); err == nil {
			t.Fatalf("accepted external base %q", root)
		}
	}
	raw := sandboxSARIF("src/a.go", `"originalUriBaseIds":{"ROOT":{"uri":"file:///workspace/","uriBaseId":"OUTSIDE"}},`)
	if _, err := normalizeSandboxReport("sarif", []byte(raw)); err == nil {
		t.Fatal("accepted chained source-root mapping")
	}
	raw = sandboxSARIF("src/a.go", `"originalUriBaseIds":{"ROOT":{"uri":"file:///workspace/"},"OUTSIDE":{"uri":"file:///elsewhere/"}},`)
	if _, err := normalizeSandboxReport("sarif", []byte(raw)); err == nil {
		t.Fatal("silently removed an unused external base")
	}
}

func TestSandboxReportPathRejections(t *testing.T) {
	for _, p := range []string{"/workspace2/a.js", "/workspace/../a.js", "/workspace/a/../../b.js", "/etc/a.js", "file:///workspace/%2e%2e/a.js", "file://host/workspace/a.js", "file:///workspace/a.js?query", "file:///workspace/a.js#fragment", "https://host/workspace/a.js", "../a.js", `a\b.js`, "/workspace/.env", "/workspace/.git/config"} {
		raw := `[{"filePath":` + strconvQuote(p) + `,"messages":[]}]`
		if _, err := normalizeSandboxReport("eslint", []byte(raw)); err == nil {
			t.Fatalf("accepted unsafe native path %q", p)
		}
	}
	for _, raw := range []string{"null", `[{"filePath":7,"messages":[]}]`, `[{"filePath":"/workspace/src/a.js","messages":[]}] {}`, "["} {
		if _, err := normalizeSandboxReport("eslint", []byte(raw)); err == nil {
			t.Fatalf("accepted invalid native report %s", raw)
		}
	}
	if _, err := normalizeSandboxReport("status", []byte(strings.Repeat("x", evidence.MaxBytes+1))); err == nil {
		t.Fatal("oversized raw report accepted")
	}
	invalid := append([]byte(`[{"filePath":"/workspace/a.js","messages":[]}]`), 0xff)
	if _, err := normalizeSandboxReport("eslint", invalid); err == nil {
		t.Fatal("invalid UTF-8 laundered by JSON decoding")
	}
	raw := `[{"filePath":"/workspace/a.js","messages":[],"native_payload":"` + strings.Repeat("<", evidence.MaxBytes/2) + `"}]`
	if !json.Valid([]byte(raw)) || len(raw) > evidence.MaxBytes {
		t.Fatal("invalid size-boundary fixture")
	}
	if _, err := normalizeSandboxReport("eslint", []byte(raw)); err == nil {
		t.Fatal("post-transform report exceeded the byte limit")
	}
}

func TestSandboxRejectsExternalSecondaryNativeLocations(t *testing.T) {
	for _, tc := range []struct{ format, raw string }{
		{"jscpd", `{"duplicates":[{"firstFile":{"name":"/workspace/a.js","start":1,"end":2},"secondFile":{"name":"/workspace2/b.js","start":1,"end":2}}]}`},
		{"knip", `{"files":[],"issues":[],"suppressed":[{"file":"file://host/workspace/b.ts","types":[{"name":"Old","line":1}]}]}`},
		{"dependency-cruiser", `{"summary":{"violations":[{"from":"/workspace/a.js","to":"file:///elsewhere/b.js","rule":{"name":"boundary","severity":"error"}}]}}`},
		{"cargo", `{"reason":"compiler-message","message":{"message":"bad","level":"warning","spans":[{"file_name":"/workspace/a.rs","line_start":1,"line_end":1,"is_primary":true},{"file_name":"/elsewhere/b.rs","line_start":2,"line_end":2,"is_primary":false}]}}`},
	} {
		if _, err := normalizeSandboxReport(tc.format, []byte(tc.raw)); err == nil {
			t.Fatalf("accepted external secondary %s location", tc.format)
		}
	}
}
