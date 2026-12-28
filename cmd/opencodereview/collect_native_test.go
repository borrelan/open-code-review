// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/session"
)

func TestNativeLocalEvidencePipeline(t *testing.T) {
	image := os.Getenv("OCR_TEST_ANALYSIS_IMAGE")
	if image == "" {
		if os.Getenv("OCR_REQUIRE_LOCAL_CHECKS") == "1" {
			t.Fatal("native local-check proof requires OCR_TEST_ANALYSIS_IMAGE")
		}
		t.Skip("set OCR_TEST_ANALYSIS_IMAGE to an existing analysis image for native analyzer proof")
	}
	t.Run("source-only", func(t *testing.T) {
		repo, _ := initRepoWithCommit(t, "inert inputs")
		commitFile(t, repo, "Cargo.toml", "[package]\nname = \"never-build\"\n", "manifest")
		if err := os.MkdirAll(filepath.Join(repo, ".opencodereview"), 0700); err != nil {
			t.Fatal(err)
		}
		commitFile(t, repo, ".opencodereview/checks.json", "invalid profile must not be loaded", "policy")
		if err := os.MkdirAll(filepath.Join(repo, "src"), 0700); err != nil {
			t.Fatal(err)
		}
		for path, code := range map[string]string{
			"src/graph.go":    "package graph\ntype A struct{ b *B }\ntype B struct{ a *A }\nfunc orphan() {}\n",
			"one/A.java":      "package one; import two.B; public class A { private void orphan() {} }",
			"two/B.java":      "package two; import one.A; public class B {}",
			"pkg/__init__.py": "# package\n",
			"pkg/a.py":        "from .b import value\ndef _orphan(): pass\n",
			"pkg/b.py":        "from .a import value\n",
			"a.dart":          "import 'b.dart';\nvoid _orphan() {}\n",
			"b.dart":          "import 'a.dart';\n",
			"a.ts":            "import './b.js';\nfunction orphan() {}\n",
			"b.js":            "import './a.ts';\n",
		} {
			target := filepath.Join(repo, path)
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, []byte(code), 0600); err != nil {
				t.Fatal(err)
			}
		}
		body := "pub fn bound(x:i32)->i32 {\n" + strings.Repeat(" let value = x + 1;\n", 22)
		commitFile(t, repo, "src/first.rs", "use crate::second::bound as other;\n"+body+"if x == 1 { 1 } else if x == 2 { 3 } else { 0 }\n}\n", "baseline")
		commitFile(t, repo, "src/second.rs", "use crate::first::bound as other;\nfn orphan() {} // orphan\n#[test] fn test_case() {}\nfn called() {}\nfn raw() {}\npub fn caller() { called(); take(&raw); take(&raw.field); take(&raw const value); take(&raw mut value); }\n"+body+"if x == 1 { 1 } else if x == 1 { 3 } else { 0 }\n}\n", "candidate")
		freshOCRHome(t)
		var called atomic.Bool
		startWorkspaceToolModel(t, func(w http.ResponseWriter, req llm.ChatRequest) {
			var text strings.Builder
			for _, m := range req.Messages {
				text.WriteString(m.ExtractText())
			}
			for _, want := range []string{"source-clones", "source-branches", "rust-repeated-condition", "source-rust-architecture", "source-rust-unused"} {
				if !strings.Contains(text.String(), want) {
					t.Errorf("request missing %s", want)
				}
			}
			called.Store(true)
			sendWorkspaceToolCalls(t, w, workspaceToolCall("done", "task_done", fixtureDoneArgs("src/second.rs")))
		})
		artifacts := t.TempDir()
		out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--collect", "--analysis-image", image, "--evidence-artifacts", artifacts, "--effort", "medium", "--concurrency", "1")
		if err != nil || !called.Load() {
			t.Fatalf("source-only review %v %.300s %.300s", err, stderr, out)
		}
		raw, err := os.ReadFile(filepath.Join(artifacts, "evidence.json"))
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := evidence.Load(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, c := range bundle.Checks {
			if strings.HasPrefix(c.ID, "source-") {
				found++
				if strings.HasSuffix(c.Tool, "-facts") && len(c.Findings) != 1 {
					t.Fatalf("expected one lead for %s: %+v", c.ID, c.Findings)
				}
				if c.Status != "completed" || c.Baseline == nil || c.Baseline.State != "comparable" || len(c.Findings) == 0 {
					t.Fatalf("incomplete analyzer %s: %s %d", c.ID, c.Status, len(c.Findings))
				}
			}
		}
		if found != 14 {
			t.Fatal("missing source checks")
		}
	})
	repo, _ := initRepoWithCommit(t, "native analysis base")
	write := func(path, content string) {
		t.Helper()
		target := filepath.Join(repo, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	body := "  let total = 0;\n  for (const value of values) {\n    total += value;\n    total += value * 2;\n    total += value * 3;\n    total += value * 4;\n    total += value * 5;\n    total += value * 6;\n    total += value * 7;\n    total += value * 8;\n    total += value * 9;\n    total += value * 10;\n  }\n  return total;\n}\n"
	write("src/a.ts", "// NATIVE_ALPHA\nexport function original(values: number[]): number {\n"+body)
	write("branchy.py", "# NATIVE_GAMMA\ndef choose(value):\n    return value\n")
	write("src/unused.ts", "export const unused = 42;\n")
	write("helper.js", "// NATIVE_DELTA\nexport const live = 1;\n")
	write("eslint.config.mjs", "export default [{files: ['**/*.js'], rules: {'no-unused-vars': 'error'}}];\n")
	write("package.json", `{"private":true,"type":"module"}`)
	write("tsconfig.json", `{"compilerOptions":{"target":"ES2020","module":"ESNext","moduleResolution":"bundler","strict":true,"noEmit":true},"include":["src/**/*.ts"]}`)
	write(".jscpd.json", `{"minLines":5,"minTokens":50,"ignore":["**/node_modules/**"]}`)
	write(".dependency-cruiser.cjs", `module.exports={forbidden:[{name:"no-circular",severity:"error",from:{},to:{circular:true}}],options:{doNotFollow:{path:"node_modules"},tsPreCompilationDeps:true}};`)
	write("knip.json", `{"entry":["src/a.ts"],"project":["src/**/*.ts"]}`)
	write("docs/decisions.md", "Use one canonical owner for shared behavior.\nA diagnostic requires source verification and a reachable consequence.\n")
	write(".opencodereview/checks.json", `{
  "schema_version":1,"context_files":["docs/decisions.md"],"checks":[
    {"id":"clones","tool":"jscpd","category":"duplication","command":["jscpd",".","--reporters","json","--output","/out/clones"],"report":"clones/jscpd-report.json","format":"jscpd","config_files":[".jscpd.json"],"success_exit_codes":[0,1]},
    {"id":"structure","tool":"qlty","category":"smells","command":["qlty","smells","--all","--sarif","--include-tests","--quiet","--no-duplication"],"format":"sarif"},
    {"id":"types","tool":"tsc","category":"types","command":["tsc","--noEmit","--pretty","false"],"format":"tsc","config_files":["tsconfig.json"]},
    {"id":"dependencies","tool":"dependency-cruiser","category":"architecture","command":["depcruise","src","--config",".dependency-cruiser.cjs","--output-type","json"],"format":"dependency-cruiser","config_files":[".dependency-cruiser.cjs"],"success_exit_codes":[0,1]},
    {"id":"unused","tool":"knip","category":"unused","command":["knip","--reporter","json","--no-progress"],"format":"knip","config_files":["package.json","knip.json"],"success_exit_codes":[0,1]},
    {"id":"eslint","tool":"eslint","category":"smells","command":["eslint","helper.js","--format","json"],"format":"eslint","config_files":["eslint.config.mjs"],"success_exit_codes":[0,1]},
    {"id":"ruff","tool":"ruff","category":"smells","command":["ruff","check","--output-format","json","branchy.py"],"format":"ruff","success_exit_codes":[0,1]}
  ]}`)
	retryTestGit(t, repo, "add", ".")
	retryTestGit(t, repo, "commit", "-qm", "native analysis policy")
	write("src/a.ts", "import { copy } from './b';\n// NATIVE_ALPHA\nexport const broken: number = 'not-a-number';\nexport function original(values: number[]): number {\n"+body)
	write("src/b.ts", "import { original } from './a';\n// NATIVE_BETA\nexport function copy(values: number[]): number {\n"+body)
	var nested strings.Builder
	nested.WriteString("# NATIVE_GAMMA\nimport os\ndef choose(value):\n")
	for depth := 1; depth <= 9; depth++ {
		nested.WriteString(strings.Repeat("    ", depth) + "if value > " + strings.Repeat("1", depth) + ":\n")
	}
	nested.WriteString(strings.Repeat("    ", 10) + "return value\n    return 0\n")
	write("branchy.py", nested.String())
	write("helper.js", "// NATIVE_DELTA\nexport const live = 1;\nconst unusedName = 2;\n")
	retryTestGit(t, repo, "add", ".")
	retryTestGit(t, repo, "commit", "-qm", "native analysis changes")

	artifacts := t.TempDir()
	if proofRoot := os.Getenv("OCR_NATIVE_PROOF_DIR"); proofRoot != "" {
		var err error
		artifacts, err = os.MkdirTemp(proofRoot, "native-pipeline-")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("retaining requested native proof artifacts at %s", artifacts)
	}
	output := filepath.Join(artifacts, "evidence.json")
	collect := newCollectCommand()
	collect.SetArgs([]string{"--allow-project-commands", "--repo", repo, "--from", "HEAD~1", "--analysis-image", image, "--evidence-artifacts", artifacts, "--output", output})
	if err := collect.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := evidence.Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	checks := make(map[string]evidence.Check)
	for _, check := range bundle.Checks {
		checks[check.ID] = check
	}
	for _, id := range []string{"clones", "structure", "dependencies", "unused", "eslint", "ruff"} {
		if checks[id].Status != "completed" {
			t.Fatalf("native %s did not complete: %+v; artifacts: %s", id, checks[id], artifacts)
		}
	}
	if len(checks["clones"].Findings) == 0 || len(checks["clones"].Findings[0].Related) != 1 {
		t.Fatalf("native duplication lost related source: %+v", checks["clones"])
	}
	if len(checks["structure"].Findings) == 0 || len(checks["dependencies"].Findings) == 0 {
		t.Fatalf("native structure/cycle signals absent: %+v %+v", checks["structure"], checks["dependencies"])
	}
	for _, id := range []string{"unused", "eslint", "ruff"} {
		if len(checks[id].Findings) == 0 {
			t.Fatalf("native %s positive diagnostic was lost: %+v", id, checks[id])
		}
	}
	if checks["unused"].Findings[0].BaselineState != "unchanged" {
		t.Fatalf("existing unused-file diagnostic misclassified: %+v", checks["unused"])
	}
	if checks["types"].Status != "failed" || len(checks["types"].Findings) != 1 || checks["types"].Findings[0].RuleID != "TS2322" {
		t.Fatalf("type failure lost its diagnosis: %+v", checks["types"])
	}
	if checks["clones"].Version == "" || checks["clones"].Findings[0].BaselineState != "new" {
		t.Fatalf("native clone comparison was not qualified: %+v", checks["clones"])
	}
	if len(bundle.Documents) != 1 || bundle.Documents[0].Path != "docs/decisions.md" || bundle.Documents[0].Revision != bundle.PolicySHA {
		t.Fatalf("policy binding lost: %+v", bundle.Documents)
	}
	if _, err := bundle.Read("types", -1, "", 0, 0, 64<<10); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src/a.ts"), []byte("dirty working copy must not be reviewed"), 0600); err != nil {
		t.Fatal(err)
	}

	server := newFakeLLM()
	server.markers = map[string]string{"NATIVE_ALPHA": "src/a.ts", "NATIVE_BETA": "src/b.ts", "NATIVE_GAMMA": "branchy.py", "NATIVE_DELTA": "helper.js"}
	var first atomic.Bool
	startFakeLLM(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if first.CompareAndSwap(false, true) {
			for _, expected := range []string{"clones", "structure", "dependencies", "types", "Use one canonical owner"} {
				if !bytes.Contains(body, []byte(expected)) {
					t.Errorf("initial model request omitted %q", expected)
				}
			}
		}
		if bytes.Contains(body, []byte("dirty working copy must not be reviewed")) {
			t.Error("model received mutable workspace instead of pinned source")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		server.ServeHTTP(w, r)
	}))
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--evidence", output, "--effort", "low", "--no-filter", "--concurrency", "1")
	if err != nil {
		t.Fatalf("native evidence review: %v\n%s", err, stderr)
	}
	var result jsonOutput
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if !first.Load() || result.Manifest == nil || result.Manifest.TerminalState != session.StateComplete || len(result.Manifest.Coverage.Completed) != 4 {
		t.Fatalf("native evidence changed review coverage: %s", out)
	}
}
