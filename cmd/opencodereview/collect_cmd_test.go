// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/agent"
	"github.com/alibaba/open-code-review/internal/config/rules"
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/spf13/cobra"
)

func TestCollectionOptionsRequireIsolatedImmutableInput(t *testing.T) {
	for _, test := range []struct {
		name string
		opts reviewOptions
		want string
	}{
		{"plain", reviewOptions{}, ""},
		{"image_without_collection", reviewOptions{analysisImage: "analysis:local"}, "require --collect"},
		{"reuse_without_collection", reviewOptions{reuseEvidence: "evidence.json"}, "require --collect"},
		{"workspace", reviewOptions{collectEvidence: true, analysisImage: "analysis:local"}, "immutable comparison"},
		{"missing_image", reviewOptions{collectEvidence: true, from: "main"}, "requires --analysis-image"},
		{"import_and_collect", reviewOptions{collectEvidence: true, from: "main", analysisImage: "analysis:local", evidencePath: "evidence.json"}, "mutually exclusive"},
		{"resume_requires_retained_bundle", reviewOptions{collectEvidence: true, from: "main", analysisImage: "analysis:local", resume: "previous"}, "original bundle"},
		{"option_injection", reviewOptions{collectEvidence: true, from: "main", analysisImage: "analysis:local", policyRef: "--help"}, "must not start"},
		{"valid_range", reviewOptions{collectEvidence: true, from: "main", analysisImage: "analysis:local"}, ""},
		{"valid_commit", reviewOptions{collectEvidence: true, commit: "HEAD", analysisImage: "analysis:local"}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateCollectionOptions(test.opts)
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v; want %q", err, test.want)
			}
		})
	}
}

func TestCollectCommandRefusesBeforeChangingOutput(t *testing.T) {
	repo := evidenceReviewRepo(t)
	output := filepath.Join(t.TempDir(), "evidence.json")
	for _, args := range [][]string{
		{"--from", "HEAD~1"},
		{"--analysis-image", "analysis:local"},
		{"--from", "missing-ref", "--analysis-image", "analysis:local"},
		{"--from", "HEAD~1", "--analysis-image", "analysis:local", "--policy-ref", "--help"},
	} {
		if err := os.WriteFile(output, []byte("preserved"), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := newCollectCommand()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs(append([]string{"--repo", repo, "--output", output}, args...))
		if err := cmd.ExecuteContext(t.Context()); err == nil {
			t.Fatalf("unexpected success for %v", args)
		}
		raw, err := os.ReadFile(output)
		if err != nil || string(raw) != "preserved" {
			t.Fatalf("failed admission changed output: %q %v", raw, err)
		}
	}
	if !commandNeedsGit(&cobra.Command{Use: "collect"}) {
		t.Fatal("collect omitted Git qualification")
	}
}

func TestCollectionPolicyResolvesIndependentlyOfRange(t *testing.T) {
	repo := evidenceReviewRepo(t)
	resolution, err := agent.ResolveComparisonInput(t.Context(), agent.Args{RepoDir: repo, From: "HEAD~1", To: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	base, err := resolveEvidencePolicy(t.Context(), repo, reviewOptions{}, resolution)
	if err != nil || base != resolution.ResolvedBase {
		t.Fatalf("default policy = %q %v", base, err)
	}
	head, err := resolveEvidencePolicy(t.Context(), repo, reviewOptions{policyRef: "HEAD"}, resolution)
	if err != nil || head != resolution.ResolvedHead {
		t.Fatalf("explicit policy = %q %v", head, err)
	}
	if _, err := resolveEvidencePolicy(t.Context(), repo, reviewOptions{policyRef: "--help"}, resolution); err == nil {
		t.Fatal("accepted policy option injection")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := resolveEvidencePolicy(ctx, repo, reviewOptions{policyRef: "HEAD"}, resolution); err == nil {
		t.Fatal("resolved policy after cancellation")
	}
}

func TestCollectionBundleOutputAndReusableInput(t *testing.T) {
	bundle, err := evidence.New(strings.Repeat("a", 40), strings.Repeat("b", 40), nil)
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	output := filepath.Join(repo, "evidence.json")
	if err := writeEvidenceBundle(t.Context(), bundle, output); err != nil {
		t.Fatal(err)
	}
	loaded, err := readReusableEvidence(t.Context(), repo, "evidence.json")
	if err != nil || loaded.Digest() != bundle.Digest() {
		t.Fatalf("reusable evidence changed: %+v %v", loaded, err)
	}
	if _, err := readReusableEvidence(t.Context(), repo, "missing.json"); err == nil {
		t.Fatal("missing reusable evidence accepted")
	}
	if got, err := readReusableEvidence(t.Context(), repo, ""); err != nil || got != nil {
		t.Fatalf("absent reuse: %v %v", got, err)
	}
	before, _ := os.ReadFile(output)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := writeEvidenceBundle(ctx, bundle, output); err == nil {
		t.Fatal("wrote evidence after cancellation")
	}
	after, _ := os.ReadFile(output)
	if !bytes.Equal(before, after) {
		t.Fatal("cancelled output replaced existing evidence")
	}
	if err := writeEvidenceBundle(t.Context(), nil, output); err == nil {
		t.Fatal("accepted nil evidence")
	}
}

func TestEvidenceToolAvailabilityDoesNotMutateDefinitions(t *testing.T) {
	defs := []llm.ToolDef{{Function: llm.FunctionDef{Name: "file_read"}}, {Function: llm.FunctionDef{Name: "evidence_read"}}}
	without := availableReviewToolDefs(defs, t.TempDir(), nil)
	if len(without) != 1 || without[0].Function.Name != "file_read" || defs[1].Function.Name != "evidence_read" {
		t.Fatal("optional tool filtering mutated configured definitions")
	}
	with := availableReviewToolDefs(defs, t.TempDir(), &evidence.Bundle{})
	if len(with) != 2 || with[1].Function.Name != "evidence_read" {
		t.Fatal("evidence retrieval unavailable for a supplied bundle")
	}
}

func TestCollectionRejectsRepositoryGitBeforeAnyHostInvocation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable fixture")
	}
	repo := evidenceReviewRepo(t)
	bin := filepath.Join(repo, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "executed")
	script := "#!/bin/sh\nprintf unsafe > '" + marker + "'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd := newCollectCommand()
	if err := cmd.Flags().Set("repo", repo); err != nil {
		t.Fatal(err)
	}
	if err := rootCmd.PersistentPreRunE(cmd, nil); err == nil {
		t.Fatal("root Git-version preflight ran before executable qualification")
	}
	cmd.SetArgs([]string{"--repo", repo, "--from", "HEAD~1", "--analysis-image", "analysis:local"})
	if err := cmd.ExecuteContext(t.Context()); err == nil {
		t.Fatal("standalone collector accepted repository Git")
	}
	if err := executeReviewContext(t.Context(), reviewOptions{repoDir: repo, from: "HEAD~1", to: "HEAD", collectEvidence: true, analysisImage: "analysis:local"}); err == nil {
		t.Fatal("combined review accepted repository Git")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("repository Git executed at a host entry: %v", err)
	}
}

func TestEvidenceAdmissionFiltersRelatedLocationsAndPolicyDocuments(t *testing.T) {
	repo := evidenceReviewRepo(t)
	resolution, err := agent.ResolveComparisonInput(t.Context(), agent.Args{RepoDir: repo, From: "HEAD~1", To: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := evidence.New(resolution.ResolvedBase, resolution.ResolvedHead, []evidence.Check{{
		ID: "clones", Tool: "jscpd", Category: "duplication", Status: "completed", ReportSHA256: strings.Repeat("c", 64), Findings: []evidence.Finding{{
			RuleID: "clone", Path: "example.go", StartLine: 1, EndLine: 1, Level: "note", Message: "a clone lead",
			Related: []evidence.Location{{Path: "private/implementation.go", StartLine: 1, EndLine: 1}},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"AGENTS.md", "private/policy.md"} {
		content := "Policy for " + path
		hash := sha256.Sum256([]byte(content))
		bundle.Documents = append(bundle.Documents, evidence.Document{Path: path, Revision: bundle.BaseSHA, SHA256: hex.EncodeToString(hash[:]), Content: content})
	}
	output := filepath.Join(t.TempDir(), "evidence.json")
	if err := writeEvidenceBundle(t.Context(), bundle, output); err != nil {
		t.Fatal(err)
	}
	cc := &commonContext{RepoDir: repo, FileFilter: &rules.FileFilter{Exclude: []string{"private/**"}}}
	loaded, err := loadReviewEvidence(t.Context(), cc, reviewOptions{from: "HEAD~1", to: "HEAD", evidencePath: output})
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.bundle.Documents) != 1 || loaded.bundle.Documents[0].Path != "AGENTS.md" || len(loaded.bundle.Checks[0].Findings[0].Related) != 0 {
		t.Fatalf("review policy leaked excluded evidence: %+v", loaded.bundle)
	}
	raw, err := json.Marshal(loaded.bundle)
	if err != nil || bytes.Contains(raw, []byte("private/")) {
		t.Fatalf("excluded evidence retained in review view: %s %v", raw, err)
	}
}
