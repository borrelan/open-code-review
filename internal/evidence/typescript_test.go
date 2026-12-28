// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestTypeScriptStructuredDiagnosticAndPrivateOutput(t *testing.T) {
	raw := []byte("src/example.ts(3,7): error TS2322: Type 'string' is not assignable to type 'number'.\nerror TS18003: no inputs found at /private/operator\nsrc/other.ts(bad,2): error TS1000: malformed coordinate\n")
	checks, err := NormalizeReport("tsc", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != "unknown" || checks[0].Category != "types" || len(checks[0].Findings) != 1 {
		t.Fatalf("wrong typed report: %+v", checks)
	}
	f := checks[0].Findings[0]
	if f.Path != "src/example.ts" || f.StartLine != 3 || f.EndLine != 3 || f.RuleID != "TS2322" || f.Level != "error" || f.Message != "Type 'string' is not assignable to type 'number'." {
		t.Fatalf("diagnostic changed: %+v", f)
	}
	if !strings.Contains(checks[0].Details, "/private/operator") || !strings.Contains(checks[0].Details, "malformed coordinate") {
		t.Fatal("operator details lost unlocated output")
	}
	b, err := New(baseSHA, headSHA, checks)
	if err != nil {
		t.Fatal(err)
	}
	filtered := b.FilterPaths(func(string) bool { return true })
	if filtered.Checks[0].Details != "" || filtered.excluded.Details != 1 || b.Checks[0].Details == "" {
		t.Fatal("model view retained unlocated diagnostic or mutated operator evidence")
	}
	for _, read := range []func() (string, error){func() (string, error) { return filtered.Read(filtered.Checks[0].ID, -1, "", 0, 0, 65536) }, func() (string, error) { return filtered.Catalog(0, 32, 65536) }} {
		content, err := read()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(content, "/private/operator") {
			t.Fatal("private detail escaped filtered getter/catalog")
		}
	}
	if strings.Contains(filtered.Context(nil, 12288), "/private/operator") {
		t.Fatal("private detail escaped snapshot")
	}
	checks, err = NormalizeTypeScript([]byte("/ocr/work/src/a.ts(1,2): error TS2322: Keep /ocr/work/ inside this message.\n"), func(p string) (string, error) {
		if !strings.HasPrefix(p, "/ocr/work/") {
			return "", errors.New("outside sandbox")
		}
		return strings.TrimPrefix(p, "/ocr/work/"), nil
	})
	if err != nil || checks[0].Findings[0].Path != "src/a.ts" || checks[0].Findings[0].Message != "Keep /ocr/work/ inside this message." {
		t.Fatalf("path adapter rewrote message or lost location: %+v %v", checks, err)
	}
}

func TestTypeScriptBoundsAndEmptyReport(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte("src/a.ts(0,1): error TS2322: message"), []byte("src/a.ts(1,0): error TS2322: message"),
		[]byte("../a.ts(1,1): error TS2322: message"), []byte("/private/a.ts(1,1): error TS2322: message"),
		[]byte(".env(1,1): error TS2322: message"), []byte("src/a.ts(9999999999999999999999999,1): error TS2322: message"),
		[]byte("src/a.ts(1,1): error TS2322: " + strings.Repeat("x", 4097)), []byte("src/a.ts(1,1): error TS2322: message\x1b"),
		{0xff}, []byte(strings.Repeat(" ", MaxBytes+1)),
	} {
		if _, err := NormalizeReport("tsc", raw); err == nil {
			t.Fatal("accepted unsafe or unbounded TypeScript diagnostic")
		}
	}
	for _, mapper := range []func(string) (string, error){func(string) (string, error) { return "", errors.New("outside sandbox") }, func(string) (string, error) { return "../private", nil }} {
		if _, err := NormalizeTypeScript([]byte("file.ts(1,1): error TS2322: message"), mapper); err == nil {
			t.Fatal("ignored failed or unsafe path adapter")
		}
	}
	checks, err := NormalizeReport("tsc", nil)
	if err != nil || len(checks[0].Findings) != 0 || checks[0].Details != "" || checks[0].Status != "unknown" {
		t.Fatalf("empty success report: %+v %v", checks, err)
	}
	checks, err = NormalizeReport("tsc", []byte(strings.Repeat("unlocated message\n", 2000)))
	if err != nil || len(checks[0].Details) > 16384 || !strings.Contains(checks[0].Details, "omitted") {
		t.Fatalf("private excerpt bound: %+v %v", checks, err)
	}
	if _, err := json.Marshal(checks); err != nil {
		t.Fatal(err)
	}
}
