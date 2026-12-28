// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alibaba/open-code-review/internal/behaviortask"
	"github.com/alibaba/open-code-review/internal/config/rules"
	"github.com/alibaba/open-code-review/internal/config/template"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/tool"
)

func evidenceReviewRepo(t *testing.T) string {
	t.Helper()
	repo, _ := initRepoWithCommit(t, "base")
	if err := os.WriteFile(filepath.Join(repo, "example.go"), []byte("package example\nfunc Value() int { return 1 }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	retryTestGit(t, repo, "add", "example.go")
	retryTestGit(t, repo, "commit", "-qm", "change")
	return repo
}

func createReviewEvidence(t *testing.T, repo, sourcePath string) string {
	t.Helper()
	directory := t.TempDir()
	report := filepath.Join(directory, "lint.sarif")
	content := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fixture-lint","version":"1.0"}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"existing-native-finding","level":"warning","message":{"text":"ANALYZER_EVIDENCE_SENTINEL"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"example.go"},"region":{"startLine":2,"endLine":2}}}]}]}]}`
	if err := os.WriteFile(report, []byte(strings.Replace(content, "example.go", sourcePath, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(directory, "evidence.json")
	command := newEvidenceCommand()
	command.SetArgs([]string{"--repo", repo, "--from", "HEAD~1", "--to", "HEAD", "--sarif", report, "--output", output})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	return output
}

func TestReviewConsumesEvidenceBeforeFirstModelRequest(t *testing.T) {
	repo := evidenceReviewRepo(t)
	path := createReviewEvidence(t, repo, "example.go")
	server := newFakeLLM()
	server.markers = map[string]string{"func Value()": "example.go"}
	var requests atomic.Int32
	startFakeLLM(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if bytes.Contains(body, []byte(`"tools"`)) && requests.Add(1) == 1 {
			if !bytes.Contains(body, []byte(`"assessments"`)) || !bytes.Contains(body, []byte(`"review_question"`)) {
				t.Error("review request omitted assessment or investigation schema")
			}
			if !bytes.Contains(body, []byte("ANALYZER_EVIDENCE_SENTINEL")) || !bytes.Contains(body, []byte("existing-native-finding")) {
				t.Error("first review request omitted imported analyzer evidence")
			}
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		server.ServeHTTP(writer, request)
	}))
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--evidence", path, "--effort", "low", "--no-filter", "--concurrency", "1")
	if err != nil {
		t.Fatalf("review: %v\n%s", err, stderr)
	}
	var result jsonOutput
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if requests.Load() == 0 || result.Manifest == nil || result.Manifest.TerminalState != session.StateComplete || len(result.Manifest.Coverage.Completed) != 1 {
		t.Fatalf("evidence changed review coverage: %s", out)
	}
	beforeResume := requests.Load()
	resumed, stderr, err := runReviewCapturingBoth(t, repo, "json", "--evidence", path, "--resume", result.SessionID, "--effort", "low", "--no-filter", "--concurrency", "1")
	if err != nil {
		t.Fatalf("resume unchanged evidence: %v\n%s", err, stderr)
	}
	var reused jsonOutput
	if err := json.Unmarshal([]byte(resumed), &reused); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != beforeResume || reused.Manifest == nil || len(reused.Manifest.Coverage.Reused) != 1 {
		t.Fatalf("unchanged evidence did not reuse coverage: %s", resumed)
	}
	for _, policy := range []struct {
		name  string
		flags []string
	}{
		{"require filter", []string{"--effort", "low"}},
		{"additional review rounds", []string{"--effort", "high", "--no-filter"}},
		{"both", []string{"--effort", "medium"}},
	} {
		t.Run(policy.name, func(t *testing.T) {
			args := append([]string{"--evidence", path, "--resume", result.SessionID, "--concurrency", "1"}, policy.flags...)
			_, _, err := runReviewCapturingBoth(t, repo, "json", args...)
			if err == nil || !strings.Contains(err.Error(), "rule identity changed") || requests.Load() != beforeResume {
				t.Errorf("changed review policy admitted or contacted model: %v requests=%d", err, requests.Load())
			}
		})
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("ANALYZER_EVIDENCE_SENTINEL"), []byte("CHANGED_ANALYZER_EVIDENCE"))
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	_, _, err = runReviewCapturingBoth(t, repo, "json", "--evidence", path, "--resume", result.SessionID, "--effort", "low", "--no-filter", "--concurrency", "1")
	if err == nil || requests.Load() != beforeResume {
		t.Fatalf("changed evidence reused checkpoints: error=%v requests=%d", err, requests.Load())
	}
}

func TestReviewRejectsStaleEvidenceWithoutModelCalls(t *testing.T) {
	repo := evidenceReviewRepo(t)
	path := createReviewEvidence(t, repo, "example.go")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := evidence.Load(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	bundle.HeadSHA = strings.Repeat("f", 40)
	data, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	startFakeLLM(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		writer.WriteHeader(http.StatusInternalServerError)
	}))
	_, _, err = runReviewCapturingBoth(t, repo, "json", "--evidence", path)
	if err == nil || !strings.Contains(err.Error(), "evidence") || requests.Load() != 0 {
		t.Fatalf("stale evidence must fail before inference: error=%v requests=%d", err, requests.Load())
	}
}

func TestReviewEvidenceRequiresCommittedInput(t *testing.T) {
	opts, err := parseReviewFlags([]string{"--evidence", "checks.json"})
	if err == nil {
		err = validateReviewOptions(&opts)
	}
	if err == nil || !strings.Contains(err.Error(), "evidence") {
		t.Fatalf("workspace evidence must be rejected: %v", err)
	}
}

func TestReviewEvidenceAdmissionProtectsVerificationSelections(t *testing.T) {
	repo := evidenceReviewRepo(t)
	output := createReviewEvidence(t, repo, "example.go")
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := evidence.Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	denied := []string{"private/blocked.go", ".docker/config.json", ".aws/credentials", ".git-credentials"}
	bundle.Checks[0].ID = "admission-check"
	bundle.Checks[0].Details = "PRIVATE_OPERATOR_DETAILS"
	bundle.Checks[0].Findings[0].Related = []evidence.Location{{Path: "helper.go", StartLine: 1, EndLine: 1}}
	for _, path := range denied {
		bundle.Checks[0].Findings = append(bundle.Checks[0].Findings, evidence.Finding{RuleID: "denied", Path: path, StartLine: 1, EndLine: 1, Level: "warning", Message: "DENIED_FINDING"})
		bundle.Checks[0].Findings[0].Related = append(bundle.Checks[0].Findings[0].Related, evidence.Location{Path: path, StartLine: 1, EndLine: 1})
	}
	for _, path := range append([]string{"AGENTS.md"}, denied...) {
		content := "Policy for " + path
		hash := sha256.Sum256([]byte(content))
		bundle.Documents = append(bundle.Documents, evidence.Document{Path: path, Revision: bundle.BaseSHA, SHA256: fmt.Sprintf("%x", hash), Content: content})
	}
	before := bundle.Digest()
	if err := writeEvidenceBundle(t.Context(), bundle, output); err != nil {
		t.Fatal(err)
	}
	cc := &commonContext{RepoDir: repo, Template: &template.Template{}, FileFilter: &rules.FileFilter{Exclude: []string{"private/**"}}}
	opts := reviewOptions{from: "HEAD~1", to: "HEAD", evidencePath: output}
	opts.localEvidence, err = loadReviewEvidence(t.Context(), cc, opts)
	if err != nil {
		t.Fatal(err)
	}
	args := reviewInputArgs(cc, opts, nil)
	if args.LocalEvidence != opts.evidenceBundle() || args.LocalEvidence == bundle {
		t.Fatal("verification did not receive the isolated admitted bundle")
	}
	provider := &tool.EvidenceReadProvider{Bundle: args.LocalEvidence}
	for _, selection := range []map[string]any{
		{"catalog": true}, {"check_id": "admission-check"}, {"check_id": "admission-check", "finding_index": 0},
		{"document_path": "AGENTS.md", "start_line": 1, "end_line": 1},
	} {
		content, err := provider.Execute(t.Context(), selection)
		if err != nil {
			t.Fatalf("allowed selection %v: %v", selection, err)
		}
		for _, secret := range append(denied, "DENIED_FINDING", "PRIVATE_OPERATOR_DETAILS") {
			if strings.Contains(content, secret) {
				t.Fatalf("selection %v leaked %q: %s", selection, secret, content)
			}
		}
		if _, finding := selection["finding_index"]; finding && (!strings.Contains(content, "ANALYZER_EVIDENCE_SENTINEL") || !strings.Contains(content, "helper.go")) {
			t.Fatalf("admitted canonical finding index lost content: %s", content)
		}
	}
	for _, path := range denied {
		if _, err := provider.Execute(t.Context(), map[string]any{"document_path": path, "start_line": 1, "end_line": 1}); err == nil {
			t.Fatalf("retrieved denied document %q", path)
		}
	}
	if _, err := provider.Execute(t.Context(), map[string]any{"check_id": "admission-check", "finding_index": 1}); err == nil {
		t.Fatal("excluded findings remained addressable")
	}
	if bundle.Digest() != before || len(bundle.Documents) != len(denied)+1 || len(bundle.Checks[0].Findings) != len(denied)+1 {
		t.Fatal("admission mutated the original evidence")
	}
}

func TestEvidenceFreezesMovingComparisonRefs(t *testing.T) {
	repo := evidenceReviewRepo(t)
	path := createReviewEvidence(t, repo, "example.go")
	cc := &commonContext{RepoDir: repo}
	opts := reviewOptions{from: "HEAD~1", to: "HEAD", evidencePath: path}
	loaded, err := loadReviewEvidence(context.Background(), cc, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "example.go"), []byte("package example\nfunc Value() int { return 2 }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	retryTestGit(t, repo, "add", "example.go")
	retryTestGit(t, repo, "commit", "-qm", "advance target")
	setup, err := prepareReviewCodeTools(context.Background(), cc, opts, loaded.resolution)
	if err != nil {
		t.Fatal(err)
	}
	content, err := setup.reader.Read(context.Background(), "example.go")
	if err != nil || setup.reader.Ref != loaded.bundle.HeadSHA || !strings.Contains(content, "return 1") || strings.Contains(content, "return 2") {
		t.Fatalf("reader escaped the evidence revision: ref=%q content=%q error=%v", setup.reader.Ref, content, err)
	}
}

func TestAnalysisEvidenceHonorsPathExclusions(t *testing.T) {
	bundle, err := evidence.New(strings.Repeat("a", 40), strings.Repeat("b", 40), []evidence.Check{{
		Tool: "fixture-lint", ReportSHA256: strings.Repeat("c", 64), Status: "unknown", Findings: []evidence.Finding{
			{RuleID: "R", Path: "example.go", StartLine: 1, EndLine: 1, Level: "warning", Message: "VISIBLE_EVIDENCE"},
			{RuleID: "R", Path: "other.go", StartLine: 1, EndLine: 1, Level: "warning", Message: "EXCLUDED_EVIDENCE"},
			{RuleID: "R", Path: ".docker/config.json", StartLine: 1, EndLine: 1, Level: "warning", Message: "PROHIBITED_DOCKER_EVIDENCE"},
			{RuleID: "R", Path: ".git-credentials", StartLine: 1, EndLine: 1, Level: "warning", Message: "PROHIBITED_GIT_EVIDENCE"},
			{RuleID: "R", Path: ".aws/credentials", StartLine: 1, EndLine: 1, Level: "warning", Message: "PROHIBITED_AWS_EVIDENCE"},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	cc := &commonContext{Template: &template.Template{}, FileFilter: &rules.FileFilter{Exclude: []string{"other.go"}}}
	opts := reviewOptions{from: "base", to: "head", localEvidence: &reviewEvidence{bundle: bundle}}
	request := analysisInputForReview(cc, opts, &llmRuntime{}, "review", diff.InputResolution{ResolvedBase: bundle.BaseSHA, ResolvedHead: bundle.HeadSHA})
	if len(request.input.Contexts) != 1 {
		t.Fatalf("Analysis evidence contexts: %+v", request.input.Contexts)
	}
	captured := request.input.Contexts[0]
	if captured.Revision != bundle.HeadSHA || !strings.Contains(captured.Source, bundle.Digest()) || !strings.Contains(captured.Content, "VISIBLE_EVIDENCE") || strings.Contains(captured.Content, "EXCLUDED_EVIDENCE") || strings.Contains(captured.Content, "PROHIBITED_") {
		t.Fatalf("Analysis evidence lost identity or exclusions: %+v", captured)
	}
}

func TestGroupingReceivesEvidenceBeforeFirstModelRequest(t *testing.T) {
	repo := retryTestRepo(t)
	path := createReviewEvidence(t, repo, "a.go")
	server := newFakeLLM()
	var requests atomic.Int32
	startFakeLLM(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if requests.Add(1) == 1 && (!bytes.Contains(body, []byte(groupingSystemPrompt)) || !bytes.Contains(body, []byte("ANALYZER_EVIDENCE_SENTINEL"))) {
			t.Error("first grouping request omitted analyzer evidence or fixture bypassed grouping")
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		server.ServeHTTP(writer, request)
	}))
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--evidence", path, "--effort", "low", "--no-filter", "--concurrency", "1")
	if err != nil {
		t.Fatalf("grouped review: %v\n%s", err, stderr)
	}
	server.assertGroupingRecognized(t)
	var result jsonOutput
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result.Manifest == nil || result.Manifest.TerminalState != session.StateComplete || len(result.Manifest.Coverage.Completed) != len(markers) {
		t.Fatalf("grouping evidence changed selected-file coverage: %s", out)
	}
}

func TestAnalysisNeverReceivesProhibitedEvidence(t *testing.T) {
	repo := evidenceReviewRepo(t)
	path := createReviewEvidence(t, repo, "example.go")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := evidence.Load(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".docker/config.json", ".git-credentials", ".aws/credentials"} {
		bundle.Checks[0].Findings = append(bundle.Checks[0].Findings, evidence.Finding{RuleID: "R", Path: name, StartLine: 1, EndLine: 1, Level: "warning", Message: "PROHIBITED_DIAGNOSTIC_SENTINEL"})
	}
	raw, err = json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	server := newFakeLLM()
	server.markers = map[string]string{"func Value()": "example.go"}
	var analysisCalls atomic.Int32
	startFakeLLM(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if bytes.Contains(body, []byte("submit_analysis")) {
			analysisCalls.Add(1)
			if bytes.Contains(body, []byte("PROHIBITED_DIAGNOSTIC_SENTINEL")) || !bytes.Contains(body, []byte("ANALYZER_EVIDENCE_SENTINEL")) {
				t.Error("Analysis request violated canonical evidence authorization")
			}
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(map[string]any{"id": "analysis-evidence", "type": "message", "role": "assistant", "model": "claude-test", "content": []any{map[string]any{"type": "tool_use", "id": "submit-evidence", "name": "submit_analysis", "input": behaviortask.Analysis{Markdown: "Analyzer context was provided; no runtime behavior is independently verified.", DeclaredCompletion: "unknown"}}}, "stop_reason": "tool_use", "usage": map[string]int{"input_tokens": 10, "output_tokens": 5}})
			return
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		server.ServeHTTP(writer, request)
	}))
	_, stderr, err := runReviewCapturingBoth(t, repo, "json", "--evidence", path, "--analysis", "--effort", "low", "--no-filter", "--concurrency", "1")
	if err != nil || analysisCalls.Load() != 1 {
		t.Fatalf("Analysis evidence path not exercised: error=%v calls=%d\n%s", err, analysisCalls.Load(), stderr)
	}
}

func TestPlainReviewNeedsAssessments(t *testing.T) {
	repo := evidenceReviewRepo(t)

	server := newFakeLLM()
	server.markers = map[string]string{"func Value()": "example.go"}
	var requests atomic.Int32
	startFakeLLM(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if bytes.Contains(body, []byte(`"tools"`)) && requests.Add(1) == 1 {
			if !bytes.Contains(body, []byte(`"assessments"`)) {
				t.Error("review request omitted assessments without an analyzer bundle")
			}
			if !bytes.Contains(body, []byte(`"review_question"`)) {
				t.Error("plain review omitted the investigation contract")
			}
			if bytes.Contains(body, []byte(`"name":"evidence_read"`)) {
				t.Error("unavailable tool advertised")
			}
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		server.ServeHTTP(writer, request)
	}))
	out, stderr, err := runReviewCapturingBoth(t, repo, "json", "--effort", "low", "--no-filter", "--concurrency", "1")
	if err != nil {
		t.Fatalf("review: %v\n%s", err, stderr)
	}
	var result jsonOutput
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if requests.Load() == 0 || result.Manifest == nil || result.Manifest.TerminalState != session.StateComplete || len(result.Manifest.Coverage.Completed) != 1 {
		t.Fatalf("plain review coverage incorrect: %s", out)
	}
}
