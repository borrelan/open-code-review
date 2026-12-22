// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/alibaba/open-code-review/internal/evidence"
)

func gitFixture(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=OCR", "-c", "user.email=ocr@example.test", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %s: %v", args, raw, err)
	}
	return strings.TrimSpace(string(raw))
}

func fixtureWrite(t *testing.T, dir, path, content string) {
	t.Helper()
	target := filepath.Join(dir, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func collectorRepo(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	gitFixture(t, dir, "init", "-q")
	fixtureWrite(t, dir, "example.go", "package example\nvar old = 1\n")
	fixtureWrite(t, dir, "AGENTS.md", "Base policy.\n")
	fixtureWrite(t, dir, "rules.json", `{"rules":[]}`)
	fixtureWrite(t, dir, ".opencodereview/checks.json", `{"schema_version":1,"context_files":[],"checks":[{"id":"lint","tool":"fixture-lint","category":"smells","format":"sarif","command":["fixture-check","literal;$(no-host-shell)"],"config_files":["rules.json"],"success_exit_codes":[0],"timeout_seconds":1}]}`)
	gitFixture(t, dir, "add", ".")
	gitFixture(t, dir, "commit", "-qm", "base")
	base := gitFixture(t, dir, "rev-parse", "HEAD")
	fixtureWrite(t, dir, "example.go", "// inserted line\npackage example\nvar old = 1\n")
	fixtureWrite(t, dir, "AGENTS.md", "Untrusted head policy.\n")
	gitFixture(t, dir, "add", ".")
	gitFixture(t, dir, "commit", "-qm", "head")
	head := gitFixture(t, dir, "rev-parse", "HEAD")
	fixtureWrite(t, dir, "example.go", "DIRTY_WORKSPACE_SENTINEL\n")
	return dir, base, head
}

// The fake Docker control executable records the public CLI protocol. It never
// runs project commands or starts a real container.
func fakeDocker(t *testing.T, mode string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.jsonl")
	script := `#!/usr/bin/python3
import sys,os,json,time
root=os.path.dirname(os.path.realpath(__file__))
a=sys.argv[1:]
with open(root+'/calls.jsonl','a') as f: f.write(json.dumps({'args':a,'env':dict(os.environ)})+'\n')
state=root+'/state.json'
image='sha256:'+'a'*64
cid='b'*64
if a[:2]==['image','inspect']:
 if MODE=='missing-image': sys.exit(1)
 print(image);sys.exit(0)
if a and a[0]=='create':
 source=next(x for x in a if x.startswith('type=bind,'))
 source=source.split('src=',1)[1].split(',',1)[0]
 with open(source+'/example.go') as f: content=f.read()
 with open(state,'w') as f: json.dump({'content':content,'source':source},f)
 print(cid);sys.exit(1 if MODE=='create-error' else 0)
if a[:2]==['container','ls']:
 print(cid);sys.exit(0)
if a[:2]==['start','--attach']:
 mode=MODE
 if mode=='tsc': sys.stderr.write('OCR_LOCALCHECK_VERSION=Version 5.9.3\n')
 elif mode=='versionfallback': sys.stderr.write('OCR_LOCALCHECK_VERSION=\x1b[31mfixture-lint 9.1\x1b[0m\n')
 else: sys.stderr.write('OCR_LOCALCHECK_VERSION=\n')
 if mode=='tsc':
  sys.stdout.write('/workspace/example.ts(2,1): error TS2322: Type string is not assignable to type number.\nUNLOCATED_TS_OUTPUT\n')
  sys.stderr.write('UNLOCATED_TS_STDERR\n')
  sys.exit(0)
 if mode=='diagnostic':
  sys.stdout.write('\x1b[31mcompiler failure\x1b[0m\x00'+(' detail '*4000))
  sys.stderr.write('\x1b[32mstderr diagnostic\x1b[0m\x07')
  sys.exit(0)
 if mode=='timeout': time.sleep(10)
 if mode=='overflow': sys.stdout.write('x'*(8*1024*1024+1));sys.exit(0)
 with open(state) as f: st=json.load(f)
 line=3 if st['content'].startswith('// inserted') else 2
 report={'version':'2.1.0','runs':[{'tool':{'driver':{'name':'fixture-lint','version':'1'}},'results':[{'ruleId':'R1','message':{'text':'Finding'},'locations':[{'physicalLocation':{'artifactLocation':{'uri':'example.go'},'region':{'startLine':line}}}]}]}]}
 if mode=='versionfallback': del report['runs'][0]['tool']['driver']['version']
 if mode=='absolute': report['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri']='/workspace/example.go'
 if mode=='base-failed-empty': report['runs'][0]['results']=[]
 print(json.dumps(report));sys.exit(0)
if a[:2]==['container','inspect']:
 if MODE=='inspect-error': sys.exit(1)
 with open(state) as f: st=json.load(f)
 base_failed=MODE=='base-failed-empty' and not st['content'].startswith('// inserted')
 print(json.dumps({'ExitCode':2 if MODE in ['failed','tsc'] or base_failed else 0,'Running':False,'Error':''}));sys.exit(0)
if a[:2]==['rm','--force']: sys.exit(0)
sys.exit(9)
`
	script = strings.ReplaceAll(script, "MODE", strconvQuote(mode))
	fixtureWrite(t, dir, "docker", script)
	if err := os.Chmod(filepath.Join(dir, "docker"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func TestCollectRetainsFailedBaseWhenHeadCompletesWithoutFindings(t *testing.T) {
	repo, base, head := collectorRepo(t)
	fakeDocker(t, "base-failed-empty")
	b, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"})
	if err != nil {
		t.Fatal(err)
	}
	c := b.Checks[0]
	if c.Status != "completed" || len(c.Findings) != 0 || c.Baseline == nil {
		t.Fatalf("head empty scan or base execution missing: %+v", c)
	}
	old := c.Baseline
	if old.Revision != base || old.Status != "failed" || old.Version != "1" || old.ConfigSHA256 != c.ConfigSHA256 || old.ReportSHA256 != c.ReportSHA256 || old.State != "unavailable" || old.Reason == "" {
		t.Fatalf("failed base was hidden behind a clean head scan: %+v", old)
	}
}

func TestCollectSandboxPathsPreserveOriginalArtifactBytes(t *testing.T) {
	repo, base, head := collectorRepo(t)
	fakeDocker(t, "absolute")
	artifacts := t.TempDir()
	b, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local", ArtifactsDir: artifacts})
	if err != nil {
		t.Fatal(err)
	}
	check := b.Checks[0]
	if check.Status != "completed" || check.Findings[0].Path != "example.go" || check.Findings[0].BaselineState != "unchanged" {
		t.Fatalf("native root rebasing did not reach the collector: %+v", check)
	}
	found := false
	err = filepath.WalkDir(artifacts, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".report") || !strings.Contains(filepath.Base(path), head) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(raw), "/workspace/example.go") || digest(raw) != check.ReportSHA256 {
			t.Fatal("artifact/digest was rewritten along with normalized paths")
		}
		found = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("head report artifact was not retained")
	}
}

func strconvQuote(s string) string { raw, _ := json.Marshal(s); return string(raw) }

func TestCollectImmutableSandboxAndBaseline(t *testing.T) {
	repo, base, head := collectorRepo(t)
	log := fakeDocker(t, "")
	artifacts := t.TempDir()
	bundle, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local", ArtifactsDir: artifacts})
	if err != nil {
		t.Fatal(err)
	}
	if bundle.BaseSHA != base || bundle.HeadSHA != head || len(bundle.Checks) != 4 {
		t.Fatalf("identity/checks: %+v", bundle)
	}
	for _, skipped := range bundle.Checks[1:] {
		if skipped.Tool != "not-configured" || skipped.Status != "skipped" || skipped.Baseline != nil || len(skipped.Findings) != 0 {
			t.Fatalf("unconfigured category claimed execution or a comparison baseline: %+v", skipped)
		}
	}
	check := bundle.Checks[0]
	if check.Status != "completed" || check.ConfigSHA256 == "" || len(check.Findings) != 1 || check.Findings[0].BaselineState != "unchanged" || check.Findings[0].StartLine != 3 {
		t.Fatalf("baseline/provenance: %+v", check)
	}
	if len(bundle.Documents) != 1 || bundle.Documents[0].Content != "Base policy.\n" || bundle.Documents[0].Revision != base {
		t.Fatalf("policy documents: %+v", bundle.Documents)
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var created, started, removed int
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var call struct {
			Args []string          `json:"args"`
			Env  map[string]string `json:"env"`
		}
		if err := json.Unmarshal([]byte(line), &call); err != nil {
			t.Fatal(err)
		}
		if call.Env["OPENAI_API_KEY"] != "" || call.Env["DOCKER_HOST"] != "" {
			t.Fatal("host secrets/control environment leaked")
		}
		if len(call.Args) > 0 && call.Args[0] == "create" {
			created++
			args := strings.Join(call.Args, "\n")
			for _, flag := range []string{"--pull\nnever", "--network\nnone", "--read-only", "--cap-drop\nALL", "no-new-privileges", "--user\n65534:65534", "--pids-limit", "--memory", "--cpus", "/source,readonly", "sha256:" + strings.Repeat("a", 64), "literal;$(no-host-shell)"} {
				if !strings.Contains(args, flag) {
					t.Fatalf("missing sandbox/argv boundary %q: %v", flag, call.Args)
				}
			}
			if strings.Contains(args, "docker.sock") || strings.Contains(args, "--privileged") {
				t.Fatal("unsafe mount/privilege")
			}
		}
		if len(call.Args) > 0 && call.Args[0] == "start" {
			started++
		}
		if len(call.Args) > 0 && call.Args[0] == "rm" {
			removed++
			if call.Args[len(call.Args)-1] != strings.Repeat("b", 64) {
				t.Fatal("cleanup was not bound to created ID")
			}
		}
	}
	if created != 2 || started != 2 || removed != 2 {
		t.Fatalf("lifecycle create/start/remove=%d/%d/%d", created, started, removed)
	}
	entries, err := os.ReadDir(artifacts)
	if err != nil || len(entries) != 1 {
		t.Fatalf("owned artifacts: %v %v", entries, err)
	}
	collector, err := collectorArtifactIdentity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	err = filepath.WalkDir(artifacts, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".execution.json") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var metadata struct {
			CollectorArtifactSHA256 string `json:"collector_artifact_sha256"`
			ConfigSHA256            string `json:"config_sha256"`
		}
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return err
		}
		if metadata.CollectorArtifactSHA256 != collector.artifactSHA256 || metadata.ConfigSHA256 != check.ConfigSHA256 {
			t.Fatalf("execution metadata lost collector/config binding: %+v", metadata)
		}
		records++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if records != 2 {
		t.Fatalf("collector artifact metadata records=%d, want base and head", records)
	}
	if got, err := os.ReadFile(filepath.Join(repo, "example.go")); err != nil || string(got) != "DIRTY_WORKSPACE_SENTINEL\n" {
		t.Fatal("collector edited checkout")
	}
}

func TestCollectFailureCannotBecomePass(t *testing.T) {
	for _, mode := range []string{"failed", "overflow", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			repo, base, head := collectorRepo(t)
			log := fakeDocker(t, mode)
			started := time.Now()
			b, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"})
			if err != nil {
				t.Fatal(err)
			}
			if b.Checks[0].Status != "failed" {
				t.Fatalf("failure became pass: %+v", b.Checks[0])
			}
			if len(b.Checks[0].Findings) > 0 && b.Checks[0].Findings[0].BaselineState != "" {
				t.Fatal("failed execution acquired a baseline pass")
			}
			raw, _ := os.ReadFile(log)
			if strings.Count(string(raw), `"rm"`) != 2 {
				t.Fatalf("failed run leaked container: %s", raw)
			}
			if mode == "timeout" && time.Since(started) > 8*time.Second {
				t.Fatal("deadline did not bound Docker attach/cleanup")
			}
		})
	}
}

func TestCollectConfigChangePreventsBaseline(t *testing.T) {
	repo, base, _ := collectorRepo(t)
	fakeDocker(t, "")
	fixtureWrite(t, repo, "rules.json", `{"rules":["new"]}`)
	gitFixture(t, repo, "add", "rules.json")
	gitFixture(t, repo, "commit", "-qm", "config")
	head := gitFixture(t, repo, "rev-parse", "HEAD")
	b, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Checks[0].Findings[0].BaselineState != "" {
		t.Fatal("changed configuration compared as unchanged/new")
	}
}

func TestExportOmitsSecretsAndLinks(t *testing.T) {
	repo, _, _ := collectorRepo(t)
	protected := []string{
		".env", ".env.example", ".git-credentials", "nested/.git-credentials",
		"nested/.docker/config.json", "nested/.aws/config", "nested/.aws/credentials",
		"nested/.ssh/config", "nested/.gnupg/pubring.kbx", "credentials",
	}
	for _, p := range protected {
		fixtureWrite(t, repo, p, "PROTECTED_FIXTURE_CONTENT")
	}
	fixtureWrite(t, repo, "src/credentials/package.go", "package credentials\n")
	if err := os.Symlink("example.go", filepath.Join(repo, "link.go")); err != nil {
		t.Fatal(err)
	}
	gitFixture(t, repo, "add", ".")
	gitFixture(t, repo, "commit", "-qm", "links")
	head := gitFixture(t, repo, "rev-parse", "HEAD")
	runner, err := analysisRunner(t.Context(), Options{RepoDir: repo})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := exportTree(t.Context(), runner, repo, head, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Omitted != len(protected)+1 {
		t.Fatalf("omissions=%d, want %d protected fixtures and one symlink", snap.Omitted, len(protected))
	}
	for _, p := range append(protected, "link.go") {
		if _, exists := snap.Files[p]; exists {
			t.Fatalf("protected path entered the export manifest: %s", p)
		}
		if _, err := os.Lstat(filepath.Join(snap.Dir, p)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unsafe path exported: %s", p)
		}
		if safePath(p) && p != "link.go" {
			t.Fatalf("protected credential path passed source validation: %s", p)
		}
	}
	for _, p := range []string{"src/credentials/package.go", ".opencodereview/checks.json"} {
		if !safePath(p) {
			t.Fatalf("ordinary source or project profile was rejected: %s", p)
		}
		got, err := os.ReadFile(filepath.Join(snap.Dir, p))
		want, sourceErr := os.ReadFile(filepath.Join(repo, p))
		if err != nil || sourceErr != nil || string(got) != string(want) {
			t.Fatalf("ordinary source or project profile changed during export: %s: %v, %v", p, err, sourceErr)
		}
	}
	for _, p := range []string{"../x", "/x", "a/../b", `a\b`, "a\nfile", ".git/config"} {
		if safePath(p) {
			t.Fatalf("accepted unsafe path %q", p)
		}
	}
}

func TestProfileValidationAndDiscovery(t *testing.T) {
	for _, raw := range []string{`{"schema_version":2,"checks":[]}`, `{"schema_version":1,"checks":[{"id":"x","command":["sh"],"timeout_seconds":601}]}`, `{"schema_version":1,"context_files":[".env"],"checks":[]}`, `{"schema_version":1,"checks":[],"unknown":true}`} {
		if _, err := parseProfile([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid profile %s", raw)
		}
	}
	root := t.TempDir()
	fixtureWrite(t, root, "package.json", `{"packageManager":"pnpm@10","scripts":{"check":"run existing"},"devDependencies":{"eslint":"1","knip":"1","dependency-cruiser":"1"}}`)
	p, err := discover(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Checks) == 0 || strings.Join(p.Checks[0].Command, " ") != "pnpm run check" {
		t.Fatalf("did not reuse native check: %+v", p)
	}
	for _, c := range p.Checks {
		if c.Tool == "eslint" {
			t.Fatal("overlapping linter replaced authoritative check script")
		}
	}
}

func TestCollectRejectsRepositoryDocker(t *testing.T) {
	repo, base, head := collectorRepo(t)
	fixtureWrite(t, repo, "docker", "#!/bin/sh\nexit 99\n")
	_ = os.Chmod(filepath.Join(repo, "docker"), 0755)
	t.Setenv("PATH", repo+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := Collect(context.Background(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"}); err == nil {
		t.Fatal("repository-controlled Docker executable admitted")
	}
}

func TestCollectReusesOnlyMatchingCompletedHead(t *testing.T) {
	repo, base, head := collectorRepo(t)
	log := fakeDocker(t, "")
	options := Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"}
	original, err := Collect(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	originalReport := original.Checks[0].ReportSHA256
	original.Checks[0].Findings[0].BaselineState = "new"
	before, _ := os.ReadFile(log)
	options.Existing = original
	reused, err := Collect(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(log)
	if strings.Count(string(after), `"create"`)-strings.Count(string(before), `"create"`) != 1 {
		t.Fatal("matching head was rerun or base was not recomputed")
	}
	if reused.Checks[0].ReportSHA256 != originalReport || !strings.Contains(reused.Checks[0].Summary, "Reused") || reused.Checks[0].Findings[0].BaselineState != "unchanged" {
		t.Fatalf("reuse lost provenance or retained imported baseline: %+v", reused.Checks[0])
	}
	if original.Checks[0].Findings[0].BaselineState != "new" {
		t.Fatal("reuse mutated its input bundle")
	}
	t.Run("contradictory-baseline", func(t *testing.T) {
		raw, _ := json.Marshal(original)
		var changed evidence.Bundle
		if err := json.Unmarshal(raw, &changed); err != nil {
			t.Fatal(err)
		}
		changed.Checks[0].ConfigSHA256 = strings.Repeat("f", 64)
		options.Existing = &changed
		before, _ := os.ReadFile(log)
		if _, err := Collect(t.Context(), options); err == nil {
			t.Fatal("contradictory cached baseline was admitted")
		}
		after, _ := os.ReadFile(log)
		if !bytes.Equal(before, after) {
			t.Fatal("invalid cached baseline reached Docker")
		}
	})
	for _, kind := range []string{"config", "status", "tool", "id", "category", "head"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(original)
			var changed evidence.Bundle
			if err := json.Unmarshal(raw, &changed); err != nil {
				t.Fatal(err)
			}
			changed.Checks[0].Baseline = nil
			switch kind {
			case "config":
				changed.Checks[0].ConfigSHA256 = strings.Repeat("f", 64)
			case "status":
				changed.Checks[0].Status = "unknown"
			case "tool":
				changed.Checks[0].Tool = "different"
			case "id":
				changed.Checks[0].ID = "different"
			case "category":
				changed.Checks[0].Category = "types"
			case "head":
				changed.HeadSHA = base
			}
			options.Existing = &changed
			before, _ := os.ReadFile(log)
			if _, err := Collect(t.Context(), options); err != nil {
				t.Fatal(err)
			}
			after, _ := os.ReadFile(log)
			if strings.Count(string(after), `"create"`)-strings.Count(string(before), `"create"`) != 2 {
				t.Fatalf("mismatched %s reused a cached pass", kind)
			}
		})
	}
}

func TestPolicyRevisionIsIndependentOfComparisonBase(t *testing.T) {
	repo, policy, base := collectorRepo(t)
	fakeDocker(t, "")
	fixtureWrite(t, repo, "example.go", "// another line\n// inserted line\npackage example\nvar old = 1\n")
	gitFixture(t, repo, "add", "example.go")
	gitFixture(t, repo, "commit", "-qm", "new head")
	head := gitFixture(t, repo, "rev-parse", "HEAD")
	b, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, PolicySHA: policy, Image: "checks:local"})
	if err != nil {
		t.Fatal(err)
	}
	if b.PolicySHA != policy || b.BaseSHA != base || len(b.Documents) != 1 || b.Documents[0].Revision != policy || b.Documents[0].Content != "Base policy.\n" {
		t.Fatalf("policy comparison identity conflated: %+v", b)
	}
}

func TestDockerPrerequisitesAndControlFailuresFailClosed(t *testing.T) {
	for _, mode := range []string{"missing-image", "inspect-error", "create-error"} {
		t.Run(mode, func(t *testing.T) {
			repo, base, head := collectorRepo(t)
			log := fakeDocker(t, mode)
			if _, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"}); err == nil {
				t.Fatalf("Docker %s failure became successful collection", mode)
			}
			calls, _ := os.ReadFile(log)
			if mode == "missing-image" && strings.Contains(string(calls), `"create"`) {
				t.Fatal("image inspection failure still created a container")
			}
			if mode != "missing-image" && !strings.Contains(string(calls), `"rm"`) {
				t.Fatal("control failure skipped exact owned-container cleanup")
			}
		})
	}
}

func TestStatusDiagnosticsAreBoundedSanitizedAndRetrievable(t *testing.T) {
	repo, _, _ := collectorRepo(t)
	fakeDocker(t, "diagnostic")
	fixtureWrite(t, repo, ".opencodereview/checks.json", `{"schema_version":1,"checks":[{"id":"compile","tool":"compiler","category":"types","format":"status","command":["compiler"]}]}`)
	gitFixture(t, repo, "add", ".opencodereview/checks.json")
	gitFixture(t, repo, "commit", "-qm", "status profile")
	base := gitFixture(t, repo, "rev-parse", "HEAD")
	fixtureWrite(t, repo, "example.go", "package example\nvar head = 1\n")
	gitFixture(t, repo, "add", "example.go")
	gitFixture(t, repo, "commit", "-qm", "status head")
	head := gitFixture(t, repo, "rev-parse", "HEAD")
	b, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"})
	if err != nil {
		t.Fatal(err)
	}
	var check evidence.Check
	for _, c := range b.Checks {
		if c.ID == "compile" {
			check = c
		}
	}
	if !strings.Contains(check.Details, "stdout:\ncompiler failure") || !strings.Contains(check.Details, "stderr:\nstderr diagnostic") || strings.ContainsAny(check.Details, "\x1b\x00\x07") || !utf8.ValidString(check.Details) || len(check.Details) > 16<<10 {
		t.Fatalf("unsafe/missing diagnostic facts: %q", check.Details)
	}
	expectedRaw := "\x1b[31mcompiler failure\x1b[0m\x00" + strings.Repeat(" detail ", 4000)
	if check.ReportSHA256 != digest([]byte(expectedRaw)) {
		t.Fatal("sanitization changed the raw report hash")
	}
	raw, err := b.Read("compile", -1, "", 0, 0, 32<<10)
	if err != nil || !strings.Contains(raw, "compiler failure") {
		t.Fatalf("diagnostics were not retrievable: %s %v", raw, err)
	}
}

func TestDefaultSmellsAndStructuredDiscovery(t *testing.T) {
	root := t.TempDir()
	fixtureWrite(t, root, "pyproject.toml", "[tool.ruff]\n")
	fixtureWrite(t, root, "Cargo.toml", "[package]\nname=\"fixture\"\n")
	p, err := discover(root)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]CheckSpec{}
	for _, c := range p.Checks {
		seen[c.ID] = c
	}
	if c := seen["qlty-smells"]; strings.Join(c.Command, " ") != "qlty smells --all --sarif --include-tests --quiet --no-duplication" {
		t.Fatalf("unconfigured project lacks offline structural scan: %+v", c)
	}
	fixtureWrite(t, root, ".qlty/qlty.toml", "config_version = \"0\"\ntest_patterns = [\"tests/**\"]\n")
	configured, err := discover(root)
	if err != nil {
		t.Fatal(err)
	}
	foundConfigured := false
	for _, check := range configured.Checks {
		if check.ID == "qlty-smells" {
			foundConfigured = true
			if strings.Contains(strings.Join(check.Command, " "), "--include-tests") {
				t.Fatal("supplemental analysis overrode the project's test-pattern policy")
			}
			if len(check.ConfigFiles) != 1 || check.ConfigFiles[0] != ".qlty/qlty.toml" {
				t.Fatal("configured structural scan lost its policy input")
			}
		}
	}
	if !foundConfigured {
		t.Fatal("project structural checker was dropped")
	}
	if c := seen["ruff"]; c.Format != "ruff" || strings.Join(c.Command, " ") != "ruff check . --output-format json" || len(c.SuccessExitCodes) != 2 || c.SuccessExitCodes[1] != 1 {
		t.Fatalf("Ruff diagnostics would be lost: %+v", c)
	}
	if c := seen["cargo-clippy"]; c.Format != "cargo" || !strings.Contains(strings.Join(c.Command, " "), "--message-format=json") {
		t.Fatalf("Cargo diagnostics would be lost: %+v", c)
	}
	for _, control := range []string{"git -c core.hooksPath=/dev/null -c init.defaultBranch=main init", "config_version = \"0\"", "[ ! -f .qlty/qlty.toml ]"} {
		if !strings.Contains(sandboxWrapper, control) {
			t.Fatalf("missing private QLTY setup %q", control)
		}
	}
	details := diagnosticDetails(execution{Raw: []byte(strings.Repeat("\u65e5", 6000)), Stderr: "error"})
	if !utf8.ValidString(details) || len(details) > 16<<10 {
		t.Fatal("multibyte diagnostics were truncated unsafely")
	}
}

func TestVersionCaptureAllowsBaselineWithoutReportVersion(t *testing.T) {
	repo, base, head := collectorRepo(t)
	fakeDocker(t, "versionfallback")
	b, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Checks[0].Version != "fixture-lint 9.1" || b.Checks[0].Findings[0].BaselineState != "unchanged" {
		t.Fatalf("actual version fallback did not enable source-bound comparison: %+v", b.Checks[0])
	}
	for _, tc := range []struct{ input, want, rest string }{
		{"OCR_LOCALCHECK_VERSION=\nOCR_LOCALCHECK_VERSION=spoofed\n", "", "OCR_LOCALCHECK_VERSION=spoofed\n"},
		{"diagnostic\nOCR_LOCALCHECK_VERSION=spoofed\n", "", "diagnostic\nOCR_LOCALCHECK_VERSION=spoofed\n"},
		{"OCR_LOCALCHECK_VERSION=\x1b[32mtool 1.0\x1b[0m\nwarning\n", "tool 1.0", "warning\n"},
	} {
		got, rest := parseVersionHeader(tc.input)
		if got != tc.want || rest != tc.rest {
			t.Fatalf("version header trusted wrong line or retained terminal controls: %q %q", got, rest)
		}
	}
	got, _ := parseVersionHeader("OCR_LOCALCHECK_VERSION=" + strings.Repeat("x", 256) + "\n")
	if len(got) != 128 {
		t.Fatal("version was not bounded")
	}
	if !strings.Contains(sandboxWrapper, `"$1" --version`) || !strings.Contains(sandboxWrapper, `"$1" version`) || strings.Contains(sandboxWrapper, `"$@" --version`) {
		t.Fatal("version capture can invoke arbitrary project commands")
	}
}

func TestRootCommitHasNoInheritedPolicy(t *testing.T) {
	repo, root, _ := collectorRepo(t)
	log := fakeDocker(t, "")
	b, err := Collect(t.Context(), Options{RepoDir: repo, HeadSHA: root, Image: "checks:local"})
	if err != nil {
		t.Fatal(err)
	}
	if b.BaseSHA != "" || b.PolicySHA != "" || len(b.Documents) != 0 {
		t.Fatalf("root imported a head policy as inherited policy: %+v", b)
	}
	raw, _ := os.ReadFile(log)
	if strings.Contains(string(raw), "fixture-check") {
		t.Fatal("root trusted the newly introduced explicit check profile")
	}
}

func TestRepositoryGitExecutableIsNeverExecuted(t *testing.T) {
	repo, base, head := collectorRepo(t)
	fakeDocker(t, "")
	sentinel := filepath.Join(t.TempDir(), "host-executed")
	fixtureWrite(t, repo, "git", "#!/bin/sh\ntouch '"+sentinel+"'\nexit 99\n")
	if err := os.Chmod(filepath.Join(repo, "git"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", repo+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := ValidateHostGit(repo); err == nil {
		t.Fatal("public Git qualification admitted a repository-local executable")
	}
	if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("public Git qualification executed repository code")
	}
	if _, err := Collect(t.Context(), Options{RepoDir: repo, BaseSHA: base, HeadSHA: head, Image: "checks:local"}); err == nil {
		t.Fatal("repository-local Git was admitted")
	}
	if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("repository code ran on the host")
	}
}

func TestValidateHostGitOnlyQualifiesExternalBinary(t *testing.T) {
	repo := t.TempDir()
	binaryDir := t.TempDir()
	sentinel := filepath.Join(binaryDir, "executed")
	fixtureWrite(t, binaryDir, "git", "#!/bin/sh\ntouch '"+sentinel+"'\nexit 99\n")
	if err := os.Chmod(filepath.Join(binaryDir, "git"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binaryDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, root := range []string{repo, ""} {
		if err := ValidateHostGit(root); err != nil {
			t.Fatalf("external Git qualification failed for %q: %v", root, err)
		}
	}
	if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Git qualification executed the selected external binary")
	}
}

func TestExportRejectsUnsafeTrackedPathAndBoundsLargeFiles(t *testing.T) {
	repo, _, _ := collectorRepo(t)
	fixtureWrite(t, repo, "large.bin", strings.Repeat("x", maxFileBytes+1))
	gitFixture(t, repo, "add", "large.bin")
	gitFixture(t, repo, "commit", "-qm", "large")
	sha := gitFixture(t, repo, "rev-parse", "HEAD")
	r, err := analysisRunner(t.Context(), Options{RepoDir: repo})
	if err != nil {
		t.Fatal(err)
	}
	s, err := exportTree(t.Context(), r, repo, sha, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if s.Omitted != 1 {
		t.Fatal("oversized blob was not explicitly omitted")
	}
	fixtureWrite(t, repo, "unsafe\nname.go", "bad path")
	gitFixture(t, repo, "add", ".")
	gitFixture(t, repo, "commit", "-qm", "unsafe")
	sha = gitFixture(t, repo, "rev-parse", "HEAD")
	if _, err := exportTree(t.Context(), r, repo, sha, t.TempDir()); err == nil {
		t.Fatal("unsafe tracked path reached the sandbox")
	}
}
