// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/evidence"
)

const evidenceCommandSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"alpha","version":"1.2"}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"R1","level":"warning","message":{"text":"check the return value"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file.txt"},"region":{"startLine":1}}}]}]},{"tool":{"driver":{"name":"zeta","version":"2"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`

func writeEvidenceCommandFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func executeEvidenceCommand(ctx context.Context, args ...string) error {
	cmd := newEvidenceCommand()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs(args)
	cmd.SetContext(ctx)
	return cmd.Execute()
}

func loadEvidenceCommandBundle(t *testing.T, path string) *evidence.Bundle {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("\n  \"schema_version\"")) {
		t.Fatalf("expected indented JSON, got %s", raw)
	}
	var bundle evidence.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	return &bundle
}

func evidenceCommandSHA(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func TestEvidenceCommandImportsReportsAtMergeBase(t *testing.T) {
	repo, base := initRepoWithCommit(t, "base")
	retryTestGit(t, repo, "checkout", "-q", "-b", "evidence-base")
	retryTestGit(t, repo, "commit", "-q", "--allow-empty", "-m", "base branch")
	retryTestGit(t, repo, "checkout", "-q", "-b", "evidence-head", base)
	retryTestGit(t, repo, "commit", "-q", "--allow-empty", "-m", "head branch")
	headBytes, err := runGitCmdStdout(repo, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSpace(string(headBytes))
	subdir := filepath.Join(repo, "nested")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeEvidenceCommandFile(t, filepath.Join(repo, "first.sarif"), evidenceCommandSARIF)
	secondRaw := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"results":[]}]}` + "\n"
	second := writeEvidenceCommandFile(t, filepath.Join(t.TempDir(), "second.sarif"), secondRaw)
	output := filepath.Join(t.TempDir(), "bundle.json")
	if err := executeEvidenceCommand(context.Background(), "--repo", subdir, "--from", "evidence-base", "--to", "evidence-head", "--sarif", "first.sarif", "--sarif", second, "--output", output); err != nil {
		t.Fatal(err)
	}
	bundle := loadEvidenceCommandBundle(t, output)
	if bundle.SchemaVersion != 2 || bundle.BaseSHA != base || bundle.HeadSHA != head || len(bundle.Checks) != 3 {
		t.Fatalf("incorrect revision binding or checks: %+v", bundle)
	}
	checks := make(map[string]evidence.Check)
	for _, check := range bundle.Checks {
		checks[check.Tool] = check
		wantSHA := evidenceCommandSHA(evidenceCommandSARIF)
		if check.Tool == "other" {
			wantSHA = evidenceCommandSHA(secondRaw)
		}
		if check.ReportSHA256 != wantSHA || check.ConfigSHA256 != "" {
			t.Fatalf("invented or incorrect provenance: %+v", check)
		}
	}
	if checks["alpha"].Status != "completed" || checks["alpha"].Version != "1.2" || len(checks["alpha"].Findings) != 1 || checks["alpha"].Findings[0].Path != "file.txt" || checks["zeta"].Status != "failed" || checks["other"].Status != "unknown" {
		t.Fatalf("lost analyzer results or failed invocation: %+v", checks)
	}
}

func TestEvidenceCommandComparisonModesAndConfig(t *testing.T) {
	repo, root := initRepoWithCommit(t, "root")
	retryTestGit(t, repo, "commit", "-q", "--allow-empty", "-m", "next")
	headBytes, err := runGitCmdStdout(repo, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSpace(string(headBytes))
	writeEvidenceCommandFile(t, filepath.Join(repo, "report.sarif"), evidenceCommandSARIF)
	config := "checks: all\n# exact configuration bytes\n"
	absoluteConfig := writeEvidenceCommandFile(t, filepath.Join(t.TempDir(), "config.yml"), config)
	writeEvidenceCommandFile(t, filepath.Join(repo, "config.yml"), config)
	for _, tt := range []struct {
		name, base, head string
		args             []string
	}{
		{"default HEAD", root, head, []string{"--from", "HEAD~1"}},
		{"single commit", root, head, []string{"--commit", "HEAD"}},
		{"root commit", "", root, []string{"--commit", root}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, configPath := range []string{"config.yml", absoluteConfig} {
				output := filepath.Join(t.TempDir(), "bundle.json")
				args := []string{"--repo", repo, "--sarif", "report.sarif", "--config-file", configPath, "--output", output}
				args = append(args, tt.args...)
				if err := executeEvidenceCommand(context.Background(), args...); err != nil {
					t.Fatal(err)
				}
				bundle := loadEvidenceCommandBundle(t, output)
				if bundle.BaseSHA != tt.base || bundle.HeadSHA != tt.head || len(bundle.Checks) != 2 {
					t.Fatalf("incorrect endpoints: %+v", bundle)
				}
				for _, check := range bundle.Checks {
					if check.ConfigSHA256 != evidenceCommandSHA(config) || check.ReportSHA256 != evidenceCommandSHA(evidenceCommandSARIF) {
						t.Fatalf("configuration/report bytes not preserved: %+v", check)
					}
				}
			}
		})
	}
}

func TestEvidenceCommandValidationPreservesOutput(t *testing.T) {
	repo, _ := initRepoWithCommit(t, "base")
	writeEvidenceCommandFile(t, filepath.Join(repo, "good.sarif"), evidenceCommandSARIF)
	writeEvidenceCommandFile(t, filepath.Join(repo, "malformed.sarif"), "{")
	writeEvidenceCommandFile(t, filepath.Join(repo, "trailing.sarif"), evidenceCommandSARIF+" {}")
	writeEvidenceCommandFile(t, filepath.Join(repo, "old.sarif"), strings.Replace(evidenceCommandSARIF, "2.1.0", "2.0.0", 1))
	writeEvidenceCommandFile(t, filepath.Join(repo, "unsafe.sarif"), strings.Replace(evidenceCommandSARIF, "file.txt", "../file.txt", 1))
	for name, size := range map[string]int64{"large.sarif": evidence.MaxBytes + 1, "large.config": (1 << 20) + 1} {
		file, err := os.Create(filepath.Join(repo, name))
		if err != nil {
			t.Fatal(err)
		}
		truncateErr := file.Truncate(size)
		if err := errors.Join(truncateErr, file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name string
		args []string
	}{
		{"no reports", []string{"--from", "HEAD"}},
		{"workspace", []string{"--sarif", "good.sarif"}},
		{"only to", []string{"--to", "HEAD", "--sarif", "good.sarif"}},
		{"mixed modes", []string{"--from", "HEAD", "--commit", "HEAD", "--sarif", "good.sarif"}},
		{"invalid from", []string{"--from", "no-such-ref", "--sarif", "good.sarif"}},
		{"invalid to", []string{"--from", "HEAD", "--to", "no-such-ref", "--sarif", "good.sarif"}},
		{"invalid commit", []string{"--commit", "no-such-ref", "--sarif", "good.sarif"}},
		{"option ref", []string{"--commit=--help", "--sarif", "good.sarif"}},
		{"missing report", []string{"--from", "HEAD", "--sarif", "missing.sarif"}},
		{"empty report path", []string{"--from", "HEAD", "--sarif="}},
		{"report directory", []string{"--from", "HEAD", "--sarif", "."}},
		{"malformed report", []string{"--from", "HEAD", "--sarif", "malformed.sarif"}},
		{"bad second report", []string{"--from", "HEAD", "--sarif", "good.sarif", "--sarif", "malformed.sarif"}},
		{"trailing report", []string{"--from", "HEAD", "--sarif", "trailing.sarif"}},
		{"unsupported report", []string{"--from", "HEAD", "--sarif", "old.sarif"}},
		{"unsafe report", []string{"--from", "HEAD", "--sarif", "unsafe.sarif"}},
		{"oversized report", []string{"--from", "HEAD", "--sarif", "large.sarif"}},
		{"missing config", []string{"--from", "HEAD", "--sarif", "good.sarif", "--config-file", "missing.yml"}},
		{"empty config path", []string{"--from", "HEAD", "--sarif", "good.sarif", "--config-file="}},
		{"config directory", []string{"--from", "HEAD", "--sarif", "good.sarif", "--config-file", "."}},
		{"oversized config", []string{"--from", "HEAD", "--sarif", "good.sarif", "--config-file", "large.config"}},
		{"ambiguous config", []string{"--from", "HEAD", "--sarif", "good.sarif", "--sarif", "good.sarif", "--config-file", "missing.yml"}},
		{"positional argument", []string{"unexpected", "--from", "HEAD", "--sarif", "good.sarif"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			output := writeEvidenceCommandFile(t, filepath.Join(t.TempDir(), "existing.json"), "previous complete evidence\n")
			args := append([]string{"--repo", repo, "--output", output}, tt.args...)
			if err := executeEvidenceCommand(context.Background(), args...); err == nil {
				t.Fatal("expected validation failure")
			}
			raw, err := os.ReadFile(output)
			if err != nil || string(raw) != "previous complete evidence\n" {
				t.Fatalf("validation failure changed output: %q, %v", raw, err)
			}
			if temps := outputTempFiles(t, filepath.Dir(output)); len(temps) != 0 {
				t.Fatalf("validation failure left output artifacts: %v", temps)
			}
		})
	}
}

func TestEvidenceCommandRejectsNonregularInputs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix special-file fixtures")
	}
	repo, _ := initRepoWithCommit(t, "base")
	report := writeEvidenceCommandFile(t, filepath.Join(repo, "good.sarif"), evidenceCommandSARIF)
	fifo := filepath.Join(repo, "input.fifo")
	if err := exec.Command("mkfifo", fifo).Run(); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	for _, path := range []string{fifo, "/dev/null"} {
		for _, config := range []bool{false, true} {
			args := []string{"--repo", repo, "--from", "HEAD", "--sarif", path}
			if config {
				args = []string{"--repo", repo, "--from", "HEAD", "--sarif", report, "--config-file", path}
			}
			if err := executeEvidenceCommand(context.Background(), args...); err == nil || !strings.Contains(err.Error(), "regular file") {
				t.Fatalf("special input %q (config=%v): %v", path, config, err)
			}
		}
	}
}

func TestEvidenceCommandWithoutProviderOrSession(t *testing.T) {
	repo, _ := initRepoWithCommit(t, "base")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OCR_HOME", home)
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	writeEvidenceCommandFile(t, filepath.Join(repo, "report.sarif"), evidenceCommandSARIF)
	output := filepath.Join(t.TempDir(), "bundle.json")
	if err := executeEvidenceCommand(context.Background(), "--repo", repo, "--commit", "HEAD", "--sarif", "report.sarif", "--output", output); err != nil {
		t.Fatal(err)
	}
	if bundle := loadEvidenceCommandBundle(t, output); len(bundle.Checks) != 2 {
		t.Fatalf("missing checks: %+v", bundle)
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("evidence import initialized user configuration/session: %v, %v", entries, err)
	}
}

func TestEvidenceCommandRejectsNonGitRepository(t *testing.T) {
	repo := t.TempDir()
	report := writeEvidenceCommandFile(t, filepath.Join(repo, "report.sarif"), evidenceCommandSARIF)
	output := filepath.Join(repo, "bundle.json")
	if err := executeEvidenceCommand(context.Background(), "--repo", repo, "--commit", "HEAD", "--sarif", report, "--output", output); err == nil {
		t.Fatal("accepted a non-Git repository")
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid repository created output: %v", err)
	}
}

func TestEvidenceCommandEnforcesAggregateAndEncodedBounds(t *testing.T) {
	repo, head := initRepoWithCommit(t, "root")
	t.Run("aggregate check count", func(t *testing.T) {
		report := writeEvidenceCommandFile(t, filepath.Join(repo, "report.sarif"), evidenceCommandSARIF)
		output := writeEvidenceCommandFile(t, filepath.Join(t.TempDir(), "bundle.json"), "previous evidence")
		args := []string{"--repo", repo, "--commit", "HEAD", "--output", output}
		for range 65 {
			args = append(args, "--sarif", report)
		}
		if err := executeEvidenceCommand(context.Background(), args...); err == nil || !strings.Contains(err.Error(), "128 checks") {
			t.Fatalf("aggregate bound not enforced by evidence package: %v", err)
		}
		raw, err := os.ReadFile(output)
		if err != nil || string(raw) != "previous evidence" {
			t.Fatalf("aggregate failure changed output: %q, %v", raw, err)
		}
	})
	t.Run("indented envelope bytes", func(t *testing.T) {
		result := `{"ruleId":"R1","message":{"text":"` + strings.Repeat("x", 4096) + `"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file.txt"},"region":{"startLine":%d}}}]}`
		var report strings.Builder
		report.WriteString(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},"results":[`)
		const suffix = `]}]}`
		count := 0
		for {
			next := fmt.Sprintf(result, count+1)
			separator := 0
			if count > 0 {
				separator = 1
			}
			if report.Len()+separator+len(next)+len(suffix) > evidence.MaxBytes {
				break
			}
			if count > 0 {
				report.WriteByte(',')
			}
			report.WriteString(next)
			count++
		}
		report.WriteString(suffix)
		if count == 0 || report.Len() > evidence.MaxBytes {
			t.Fatalf("fixture must fit the raw SARIF bound: count=%d bytes=%d", count, report.Len())
		}
		checks, err := evidence.FromSARIF([]byte(report.String()))
		if err != nil {
			t.Fatalf("invalid bounded SARIF fixture: %v", err)
		}
		bundle, err := evidence.New("", head, checks)
		if err != nil {
			t.Fatalf("fixture must pass compact bundle validation: %v", err)
		}
		compact, err := json.Marshal(bundle)
		if err != nil || len(compact) > evidence.MaxBytes {
			t.Fatalf("fixture must fit the compact encoding: %d, %v", len(compact), err)
		}
		encoded, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil || len(encoded)+1 <= evidence.MaxBytes {
			t.Fatalf("fixture must exceed the encoded bound: %d, %v", len(encoded), err)
		}
		t.Logf("derived %d findings: SARIF=%d compact=%d indented=%d limit=%d", count, report.Len(), len(compact), len(encoded)+1, evidence.MaxBytes)
		path := writeEvidenceCommandFile(t, filepath.Join(repo, "large-output.sarif"), report.String())
		output := writeEvidenceCommandFile(t, filepath.Join(t.TempDir(), "bundle.json"), "previous evidence")
		if err := executeEvidenceCommand(context.Background(), "--repo", repo, "--commit", "HEAD", "--sarif", path, "--output", output); err == nil || !strings.Contains(err.Error(), "indented evidence JSON exceeds") {
			t.Fatalf("encoded bound not enforced: %v", err)
		}
		raw, err := os.ReadFile(output)
		if err != nil || string(raw) != "previous evidence" {
			t.Fatalf("encoding failure changed output: %q, %v", raw, err)
		}
	})
}

func TestReadEvidenceFileBoundsAndErrors(t *testing.T) {
	repo := t.TempDir()
	for _, content := range []string{"", "abc", "abcd"} {
		path := writeEvidenceCommandFile(t, filepath.Join(repo, "input"), content)
		raw, err := readEvidenceFile(context.Background(), repo, path, 3)
		if len(content) > 3 {
			if err == nil {
				t.Fatal("accepted oversized input")
			}
		} else if err != nil || string(raw) != content {
			t.Fatalf("bounded input %q: %q, %v", content, raw, err)
		}
	}
	if _, err := readEvidenceFile(context.Background(), repo, "missing", 3); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file error lost its type: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := readEvidenceFile(ctx, repo, "missing", 3); !errors.Is(err, context.Canceled) {
		t.Fatalf("read cancellation lost: %v", err)
	}
}

func TestEvidenceCommandCancellationAndOutputErrors(t *testing.T) {
	repo, _ := initRepoWithCommit(t, "base")
	report := writeEvidenceCommandFile(t, filepath.Join(repo, "report.sarif"), evidenceCommandSARIF)
	args := []string{"--repo", repo, "--from", "HEAD", "--sarif", report}
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		output := filepath.Join(t.TempDir(), "bundle.json")
		if err := executeEvidenceCommand(ctx, append(args, "--output", output)...); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation not returned: %v", err)
		}
		if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cancelled command created output: %v", err)
		}
	})
	for _, path := range []string{t.TempDir(), filepath.Join(t.TempDir(), "absent", "bundle.json")} {
		if err := executeEvidenceCommand(context.Background(), append(args, "--output", path)...); err == nil {
			t.Fatalf("output error not returned for %q", path)
		}
	}
	t.Run("write failure", func(t *testing.T) {
		closed, err := os.CreateTemp(t.TempDir(), "closed-stdout")
		if err != nil {
			t.Fatal(err)
		}
		if err := closed.Close(); err != nil {
			t.Fatal(err)
		}
		previous := os.Stdout
		os.Stdout = closed
		t.Cleanup(func() { os.Stdout = previous })
		if err := executeEvidenceCommand(context.Background(), append(args, "--output", "-")...); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("write failure not returned: %v", err)
		}
	})
}

func TestEvidenceImportBudget(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check evidence.Check
		count int
		want  string
	}{
		{"checks", evidence.Check{}, 129, "128 checks"},
		{"findings", evidence.Check{Findings: make([]evidence.Finding, 5001)}, 2, "10000 findings"},
		{"bytes", evidence.Check{Details: strings.Repeat("x", 1<<20)}, 8, "8 MiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var budget evidence.CheckBudget
			for i := 0; i < tc.count; i++ {
				err := budget.Add([]evidence.Check{tc.check})
				if i < tc.count-1 && err != nil {
					t.Fatalf("premature bound at %d: %v", i, err)
				}
				if i == tc.count-1 && (err == nil || !strings.Contains(err.Error(), tc.want)) {
					t.Fatalf("missing %s bound: %v", tc.name, err)
				}
			}
		})
	}
}
