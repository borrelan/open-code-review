// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"fmt"
	"path"
	"strings"

	"github.com/alibaba/open-code-review/internal/evidence"
)

var sourceGrammars = []struct {
	name       string
	extensions []string
}{
	{"rust", []string{".rs"}}, {"go", []string{".go"}}, {"python", []string{".py"}},
	{"java", []string{".java"}}, {"dart", []string{".dart"}},
	{"web", []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}},
}

func sourceLanguages(files map[string]treeFile) map[string]bool {
	extensions := map[string]bool{}
	for file := range files {
		extensions[path.Ext(file)] = true
	}
	selected := map[string]bool{}
	for _, g := range sourceGrammars {
		for _, ext := range g.extensions {
			if extensions[ext] {
				selected[g.name] = true
				break
			}
		}
	}
	return selected
}

// Only image-owned executables and rules. Run from the private output directory
// so neither module discovery nor command lookup starts in the reviewed tree.
func sourceOnlyProfile(languages map[string]bool) Profile {
	p := Profile{SchemaVersion: 1, Checks: []CheckSpec{
		{ID: "source-clones", Tool: "jscpd", Category: "duplication", Format: "jscpd", Report: "clones/jscpd-report.json",
			Command: []string{"/usr/local/bin/jscpd", "/workspace", "--config", "/out/clone.json", "--absolute", "--workers", "1", "--no-gitignore", "--min-lines", "12", "--min-tokens", "100", "--reporters", "json", "--output", "/out/clones"}},
		{ID: "source-branches", Tool: "semgrep", Category: "smells", Format: "sarif",
			Command: []string{"/usr/local/bin/semgrep", "scan", "--config", "/out/source.yml", "--metrics", "off", "--disable-version-check", "--no-git-ignore", "--jobs", "1", "--sarif", "/workspace"}},
	}}
	for _, g := range sourceGrammars {
		if !languages[g.name] {
			continue
		}
		for _, category := range []string{"architecture", "unused"} {
			p.Checks = append(p.Checks, CheckSpec{ID: "source-" + g.name + "-" + category, Tool: "ocr-" + g.name + "-facts", Category: category, Format: "sarif",
				Command: []string{"/usr/bin/python3", "-I", "-B", "/opt/ocr/source_facts.py", g.name, category}})
		}
	}
	return p
}

// Compile each pattern in its own language. A single mixed Semgrep language
// list can silently parse a Rust expression using another language's grammar.
func sourceRules() string {
	var rules strings.Builder
	rules.WriteString("rules:\n")
	for _, lang := range []string{"rust", "go", "javascript", "typescript", "java"} {
		condition := "($COND)"
		if lang == "go" || lang == "rust" {
			condition = "$COND"
		}
		body := "$BODY"
		if lang == "java" {
			body += ";"
		}
		fmt.Fprintf(&rules, `  - id: %[1]s-repeated-condition
    languages: [%[1]s]
    message: Consecutive branches test the same expression. Check for a missing case or a state change.
    severity: WARNING
    pattern: |
      if %[2]s { ... } else if %[2]s { ... }
  - id: %[1]s-identical-branches
    languages: [%[1]s]
    message: Both branches have the same body. Check whether the distinction is intentional.
    severity: WARNING
    pattern: |
      if %[2]s { %[3]s } else { %[3]s }
`, lang, condition, body)
	}
	return rules.String()
}

// RequireSourceChecks gates combined collection and review before any model
// request. Standalone collection still retains failures for diagnosis.
func RequireSourceChecks(b *evidence.Bundle) error {
	languages := map[string]bool{}
	for _, c := range b.Checks {
		for _, g := range sourceGrammars {
			if strings.HasPrefix(c.ID, "source-"+g.name+"-") {
				languages[g.name] = true
			}
		}
	}
	for _, spec := range sourceOnlyProfile(languages).Checks {
		found := false
		for _, c := range b.Checks {
			if c.ID != spec.ID || c.Tool != spec.Tool {
				continue
			}
			found = c.Status == "completed" && (b.BaseSHA == "" || c.Baseline != nil && c.Baseline.Status == "completed" && c.Baseline.State == "comparable")
			break
		}
		if !found {
			return fmt.Errorf("source check %s incomplete or missing a comparable baseline; inspect retained evidence", spec.ID)
		}
	}
	return nil
}
