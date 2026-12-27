// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package localcheck executes project checks against immutable exported Git
// trees in an offline Docker sandbox. Imported reusable checks remain producer
// assertions, not authenticated CI execution receipts.
package localcheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/gitcmd"
)

type Options struct {
	AllowProjectCommands                                                   bool
	RepoDir, BaseSHA, HeadSHA, PolicySHA, Image, ProfilePath, ArtifactsDir string
	Runner                                                                 *gitcmd.Runner
	Existing                                                               *evidence.Bundle
}

func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func Collect(ctx context.Context, opts Options) (bundle *evidence.Bundle, retErr error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !revision(opts.HeadSHA) || (opts.BaseSHA != "" && !revision(opts.BaseSHA)) || (opts.PolicySHA != "" && !revision(opts.PolicySHA)) {
		return nil, errors.New("local checks require full immutable Git revisions")
	}
	if opts.PolicySHA == "" {
		opts.PolicySHA = opts.BaseSHA
	}
	if opts.ProfilePath != "" && !opts.AllowProjectCommands {
		return nil, errors.New("explicit profile requires permission for project commands")
	}
	if opts.ProfilePath != "" && !safePath(opts.ProfilePath) {
		return nil, errors.New("profile path must be a safe policy-tree-relative path")
	}
	if opts.Existing != nil {
		if err := opts.Existing.Validate(opts.Existing.BaseSHA, opts.Existing.HeadSHA); err != nil {
			return nil, fmt.Errorf("validate reusable evidence: %w", err)
		}
	}
	collector, err := collectorArtifactIdentity(ctx)
	if err != nil {
		return nil, err
	}
	temp, err := os.MkdirTemp("", "ocr-localcheck-")
	if err != nil {
		return nil, err
	}
	defer func() { retErr = errors.Join(retErr, os.RemoveAll(temp)) }()
	docker, err := newDocker(ctx, opts.RepoDir, opts.Image, filepath.Join(temp, "docker"))
	if err != nil {
		return nil, err
	}
	runner, err := analysisRunner(ctx, opts)
	if err != nil {
		return nil, err
	}
	head, err := exportTree(ctx, runner, opts.RepoDir, opts.HeadSHA, filepath.Join(temp, "head"))
	if err != nil {
		return nil, err
	}
	var base *snapshot
	if opts.BaseSHA != "" {
		base, err = exportTree(ctx, runner, opts.RepoDir, opts.BaseSHA, filepath.Join(temp, "base"))
		if err != nil {
			return nil, err
		}
	}
	policy := base
	if opts.PolicySHA != "" && (policy == nil || policy.SHA != opts.PolicySHA) {
		policy, err = exportTree(ctx, runner, opts.RepoDir, opts.PolicySHA, filepath.Join(temp, "policy"))
		if err != nil {
			return nil, err
		}
	}
	profile, profileRaw, docs, err := loadPolicy(ctx, runner, opts, policy, head)
	if err != nil {
		return nil, err
	}
	artifacts, err := artifactDirectory(opts.ArtifactsDir)
	if err != nil {
		return nil, err
	}
	var checks []evidence.Check
	for _, spec := range profile.Checks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var old []evidence.Check
		if base != nil {
			old, err = collectCheck(ctx, docker, opts, base, profileRaw, spec, artifacts, collector)
			if err != nil {
				return nil, err
			}
		}
		config, configErr := configuration(head, profileRaw, spec, docker.image, collector)
		current := reusableChecks(opts, spec, config)
		if configErr != nil {
			current = nil
		}
		if len(current) == 0 {
			current, err = collectCheck(ctx, docker, opts, head, profileRaw, spec, artifacts, collector)
			if err != nil {
				return nil, err
			}
		}
		compareFindings(base, head, old, current)
		checks = append(checks, current...)
		if _, err := evidence.New(opts.BaseSHA, opts.HeadSHA, checks); err != nil {
			return nil, err
		}
	}
	for _, category := range []string{"duplication", "smells", "architecture", "unused"} {
		found := false
		for _, check := range checks {
			if check.Category == category {
				found = true
				break
			}
		}
		if !found {
			checks = append(checks, evidence.Check{ID: "not-configured-" + category, Tool: "not-configured", Category: category, Scope: "repository", Status: "skipped", ReportSHA256: digest(nil), Summary: "No project-owned check configured for this category; no check executed.", Findings: []evidence.Finding{}})
		}
	}
	bundle, err = evidence.New(opts.BaseSHA, opts.HeadSHA, checks)
	if err != nil {
		return nil, err
	}
	bundle.PolicySHA = opts.PolicySHA
	bundle.Documents = docs
	if err := bundle.Validate(opts.BaseSHA, opts.HeadSHA); err != nil {
		return nil, err
	}
	return bundle, nil
}

func loadPolicy(ctx context.Context, r *gitcmd.Runner, opts Options, policy, head *snapshot) (Profile, []byte, []evidence.Document, error) {
	var profile Profile
	var raw []byte
	var docs []evidence.Document
	if opts.AllowProjectCommands && policy != nil {
		p := opts.ProfilePath
		if p == "" {
			p = DefaultProfilePath
		}
		content, found, err := treeContent(ctx, r, opts.RepoDir, policy, p, maxDocumentBytes)
		if err != nil {
			return profile, nil, nil, err
		}
		if found {
			raw = content
			profile, err = parseProfile(raw)
			if err != nil {
				return profile, nil, nil, err
			}
		} else if opts.ProfilePath != "" {
			return profile, nil, nil, errors.New("explicit check profile is absent from the policy revision")
		}
	} else if opts.ProfilePath != "" {
		return profile, nil, nil, errors.New("root commit has no prior policy tree for an explicit profile")
	}
	if raw == nil {
		source := head
		if policy != nil {
			source = policy
		}
		var err error
		if opts.AllowProjectCommands {
			profile, err = discover(source.Dir)
		} else {
			profile = sourceOnlyProfile(sourceLanguages(head.Files))
		}
		if err != nil {
			return profile, nil, nil, err
		}
		raw, err = json.Marshal(profile)
		if err != nil {
			return profile, nil, nil, err
		}
		profile, err = parseProfile(raw)
		if err != nil {
			return profile, nil, nil, err
		}
	}
	for i := range profile.Checks {
		profile.Checks[i].projectCommand = opts.AllowProjectCommands
	}
	if policy != nil {
		paths := append([]string{"AGENTS.md", "CONTRIBUTING.md", "docs/architecture.md"}, profile.ContextFiles...)
		seen := map[string]bool{}
		for _, p := range paths {
			if seen[p] {
				continue
			}
			seen[p] = true
			content, found, err := treeContent(ctx, r, opts.RepoDir, policy, p, maxDocumentBytes)
			if err != nil {
				return profile, nil, nil, err
			}
			if !found {
				continue
			}
			docs = append(docs, evidence.Document{Path: p, Revision: policy.SHA, SHA256: digest(content), Content: string(content)})
		}
	}
	return profile, raw, docs, nil
}

func configuration(source *snapshot, profile []byte, spec CheckSpec, image string, collector collectorIdentity) (string, error) {
	if !lowerHex(collector.artifactSHA256, 64) {
		return "", errors.New("qualified collector artifact identity is required")
	}
	type input struct{ Path, SHA256 string }
	identity := struct {
		Image                   string
		CollectorArtifactSHA256 string
		ProfileSHA256           string
		SandboxSHA256           string
		DefaultConfigSHA256     string
		Spec                    CheckSpec
		Inputs                  []input
	}{Image: image, CollectorArtifactSHA256: collector.artifactSHA256, ProfileSHA256: digest(profile), SandboxSHA256: digest([]byte(spec.sandbox())), Spec: spec}
	if len(spec.Command) > 0 && spec.Command[0] == "qlty" {
		if _, ok := source.Files[".qlty/qlty.toml"]; !ok {
			identity.DefaultConfigSHA256 = digest([]byte(defaultQLTYConfig))
		}
	}
	paths := slices.Clone(spec.ConfigFiles)
	slices.Sort(paths)
	for _, p := range slices.Compact(paths) {
		if _, ok := source.Files[p]; !ok {
			return "", fmt.Errorf("declared configuration %q is unavailable in the exported source", p)
		}
		raw, err := os.ReadFile(filepath.Join(source.Dir, filepath.FromSlash(p)))
		if err != nil {
			return "", err
		}
		if len(raw) > maxFileBytes {
			return "", errors.New("configuration file exceeds source limit")
		}
		identity.Inputs = append(identity.Inputs, input{p, digest(raw)})
	}
	raw, err := json.Marshal(identity)
	if err != nil {
		return "", err
	}
	return digest(raw), nil
}

func collectCheck(ctx context.Context, d *dockerControl, opts Options, source *snapshot, profile []byte, spec CheckSpec, artifacts string, collector collectorIdentity) ([]evidence.Check, error) {
	config, err := configuration(source, profile, spec, d.image, collector)
	if err != nil {
		return []evidence.Check{{ID: spec.ID, Tool: spec.Tool, Category: spec.Category, Scope: "repository", Status: "unavailable", Summary: "A declared tool configuration was not available in the bounded source export.", ReportSHA256: digest(nil), Findings: []evidence.Finding{}}}, nil
	}
	result, err := d.run(ctx, source.Dir, spec)
	if err != nil {
		return nil, err
	}
	status := "failed"
	if slices.Contains(spec.SuccessExitCodes, result.ExitCode) && !result.Overflow && !result.TimedOut {
		status = "completed"
	}
	if result.ExitCode == 126 || result.ExitCode == 127 {
		status = "unavailable"
	}
	summary := fmt.Sprintf("exit=%d; exported=%d files; omitted=%d files; offline sandbox: memory=%dMiB pids=128 cpus=2 timeout=%ds", result.ExitCode, len(source.Files), source.Omitted, spec.memoryMiB(), spec.TimeoutSeconds)
	summary += "; tool-native exclusions and supported languages still apply; coverage is not measured"
	if result.Overflow {
		summary += "; report exceeded 8MiB"
	}
	if result.TimedOut {
		summary += "; check deadline exceeded"
	}
	parsed, parseErr := normalizeSandboxReport(spec.Format, result.Raw)
	if result.Overflow || result.TimedOut || parseErr != nil || len(parsed) == 0 {
		if parseErr != nil {
			summary += "; report could not be normalized"
		}
		if status != "unavailable" {
			status = "failed"
		}
		parsed = []evidence.Check{{Findings: []evidence.Finding{}}}
	}
	if status == "completed" {
		for _, check := range parsed {
			if check.Status == "failed" {
				status = "failed"
				break
			}
		}
	}
	for i := range parsed {
		c := &parsed[i]
		c.ID = spec.ID
		if len(parsed) > 1 {
			c.ID = fmt.Sprintf("%s-%d", spec.ID, i+1)
		}
		c.Tool = spec.Tool
		c.Category = spec.Category
		c.Scope = "repository"
		c.ConfigSHA256 = config
		c.ReportSHA256 = digest(result.Raw)
		if c.Version == "" || c.Version == "unknown" {
			c.Version = result.Version
		}
		c.Summary = summary
		if spec.Format == "status" || status != "completed" || parseErr != nil {
			c.Details = diagnosticDetails(result)
		}
		if c.Status != "failed" || status != "completed" {
			c.Status = status
		}
		for j := range c.Findings {
			c.Findings[j].BaselineState = ""
		}
	}
	if err := writeArtifacts(artifacts, opts, source.SHA, profile, d.image, spec, config, status, result, collector); err != nil {
		return nil, err
	}
	return parsed, nil
}

func reusableChecks(opts Options, spec CheckSpec, config string) []evidence.Check {
	if opts.Existing == nil || opts.Existing.HeadSHA != opts.HeadSHA || config == "" {
		return nil
	}
	for _, c := range opts.Existing.Checks {
		if c.ID != spec.ID || c.Tool != spec.Tool || c.Category != spec.Category || c.ConfigSHA256 != config || c.Status != "completed" {
			continue
		}
		// Round-trip copying retains related locations without sharing mutable slices.
		raw, _ := json.Marshal(c)
		var copy evidence.Check
		_ = json.Unmarshal(raw, &copy)
		for i := range copy.Findings {
			copy.Findings[i].BaselineState = ""
		}
		copy.Summary = "Reused matching producer assertions; CI execution is not authenticated. " + c.Summary
		copy.Summary = truncateUTF8(copy.Summary, 1024)
		return []evidence.Check{copy}
	}
	return nil
}
