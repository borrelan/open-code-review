// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"strings"
	"testing"
)

func TestSandboxTypeScriptPathsAreTypedAndStrict(t *testing.T) {
	for _, path := range []string{"/workspace/src/a.ts", "file:///workspace/src/a.ts", "src/a.ts"} {
		raw := []byte(path + "(2,3): error TS2322: Keep /workspace/message unchanged.\n")
		checks, err := normalizeSandboxReport("tsc", raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(checks) != 1 || len(checks[0].Findings) != 1 || checks[0].ReportSHA256 != digest(raw) {
			t.Fatalf("lost TypeScript finding/provenance: %+v", checks)
		}
		f := checks[0].Findings[0]
		if f.Path != "src/a.ts" || f.RuleID != "TS2322" || f.StartLine != 2 || f.Message != "Keep /workspace/message unchanged." {
			t.Fatalf("TypeScript path or source diagnostic was rewritten incorrectly: %+v", f)
		}
	}
	for _, path := range []string{"/workspace2/a.ts", "/workspace/../a.ts", "file://outside/workspace/a.ts", "file:///outside/a.ts"} {
		if _, err := normalizeSandboxReport("tsc", []byte(path+"(2,3): error TS2322: rejected\n")); err == nil {
			t.Fatalf("accepted external TypeScript path %q", path)
		}
	}
}

func TestCollectTypeScriptFailureKeepsLocatedFindingsAndPrivateDetails(t *testing.T) {
	repo, _, _ := collectorRepo(t)
	fakeDocker(t, "tsc")
	fixtureWrite(t, repo, ".opencodereview/checks.json", `{"schema_version":1,"checks":[{"id":"types","tool":"tsc","category":"types","format":"tsc","command":["tsc","--noEmit","--pretty","false"]}]}`)
	fixtureWrite(t, repo, "example.ts", "const value: number = 'wrong';\n")
	gitFixture(t, repo, "add", ".")
	gitFixture(t, repo, "commit", "-qm", "TypeScript base")
	base := gitFixture(t, repo, "rev-parse", "HEAD")
	fixtureWrite(t, repo, "example.ts", "// inserted\nconst value: number = 'wrong';\n")
	gitFixture(t, repo, "add", "example.ts")
	gitFixture(t, repo, "commit", "-qm", "TypeScript head")
	head := gitFixture(t, repo, "rev-parse", "HEAD")
	b, err := Collect(t.Context(), Options{AllowProjectCommands: true, RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range b.Checks {
		if c.ID != "types" {
			continue
		}
		found = true
		if c.Status != "failed" || len(c.Findings) != 1 || c.Findings[0].RuleID != "TS2322" || c.Findings[0].Path != "example.ts" || c.Version != "Version 5.9.3" || c.Baseline == nil || c.Baseline.Status != "failed" || c.Baseline.State != "unavailable" {
			t.Fatalf("compiler failure became a clean or unlocated scan: %+v", c)
		}
		if !strings.Contains(c.Details, "UNLOCATED_TS_OUTPUT") || !strings.Contains(c.Details, "UNLOCATED_TS_STDERR") {
			t.Fatal("operator compiler diagnostics were discarded")
		}
	}
	if !found {
		t.Fatal("TypeScript check missing")
	}
	filtered := b.FilterPaths(func(path string) bool { return path == "example.ts" })
	for _, c := range filtered.Checks {
		if c.Details != "" {
			t.Fatal("unlocated compiler output survived model-facing filtering")
		}
	}
	if strings.Contains(b.Context([]string{"example.ts"}, 12288), "UNLOCATED_TS_") {
		t.Fatal("raw compiler text entered initial model context")
	}
}

func TestDiscoveryUsesTypedTypeScriptOnlyForKnownDirectCommand(t *testing.T) {
	for _, tc := range []struct{ script, format, first string }{
		{"tsc --noEmit", "tsc", "tsc"}, {"tsc --noEmit --pretty false", "tsc", "tsc"}, {"custom-types --check", "status", "npm"}, {"tsc\n--noEmit", "status", "npm"}, {"", "tsc", "tsc"},
	} {
		root := t.TempDir()
		fixtureWrite(t, root, "package.json", `{"devDependencies":{"typescript":"5"},"scripts":{"typecheck":`+strconvQuote(tc.script)+`}}`)
		fixtureWrite(t, root, "tsconfig.json", `{}`)
		p, err := discover(root)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, c := range p.Checks {
			if c.ID == "typecheck" {
				found = true
				if c.Format != tc.format || c.Command[0] != tc.first {
					t.Fatalf("discovery mislabeled project script %q as direct compiler output: %+v", tc.script, c)
				}
			}
		}
		if !found {
			t.Fatalf("typecheck was not discovered for %q", tc.script)
		}
	}
}
