// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/alibaba/open-code-review/internal/agent"
	"github.com/alibaba/open-code-review/internal/behaviortask"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/localcheck"
	"github.com/alibaba/open-code-review/internal/session"
)

type reviewEvidence struct {
	bundle     *evidence.Bundle
	resolution *diff.InputResolution
}

func (opts reviewOptions) evidenceBundle() *evidence.Bundle {
	if opts.localEvidence == nil {
		return nil
	}
	return opts.localEvidence.bundle
}

func (opts reviewOptions) evidenceResolution() *diff.InputResolution {
	if opts.localEvidence == nil {
		return nil
	}
	return opts.localEvidence.resolution
}

func loadReviewEvidence(ctx context.Context, cc *commonContext, opts reviewOptions) (*reviewEvidence, error) {
	if opts.evidencePath == "" && !opts.collectEvidence {
		return nil, nil
	}
	if opts.from == "" && opts.commit == "" {
		return nil, fmt.Errorf("--evidence requires --from or --commit; workspace evidence has no immutable comparison head")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolution, err := agent.ResolveComparisonInput(ctx, agent.Args{
		RepoDir: cc.RepoDir, From: opts.from, To: opts.to, Commit: opts.commit, GitRunner: cc.GitRunner,
	})
	if err != nil {
		return nil, fmt.Errorf("resolve evidence comparison: %w", err)
	}
	var bundle *evidence.Bundle
	if opts.collectEvidence {
		policy, err := resolveEvidencePolicy(ctx, cc.RepoDir, opts, resolution)
		if err != nil {
			return nil, err
		}
		existing, err := readReusableEvidence(ctx, cc.RepoDir, opts.reuseEvidence)
		if err != nil {
			return nil, err
		}
		artifacts := opts.evidenceArtifacts
		if artifacts != "" && !filepath.IsAbs(artifacts) {
			artifacts = filepath.Join(cc.RepoDir, artifacts)
		}
		if artifacts == "" {
			parent, err := session.SessionsDir(cc.RepoDir)
			if err != nil {
				return nil, err
			}
			if err := os.MkdirAll(parent, 0700); err != nil {
				return nil, err
			}
			artifacts, err = os.MkdirTemp(parent, "evidence-")
			if err != nil {
				return nil, err
			}
		}
		bundle, err = localcheck.Collect(ctx, localcheck.Options{
			RepoDir: cc.RepoDir, BaseSHA: resolution.ResolvedBase, HeadSHA: resolution.ResolvedHead,
			PolicySHA: policy, Image: opts.analysisImage,
			ArtifactsDir: artifacts, Runner: cc.GitRunner, Existing: existing,
		})
		if err != nil {
			return nil, fmt.Errorf("collect local evidence: %w", err)
		}
		if err := writeEvidenceBundle(ctx, bundle, filepath.Join(artifacts, "evidence.json")); err != nil {
			return nil, fmt.Errorf("retain collected evidence: %w", err)
		}
		fmt.Fprintf(os.Stderr, "[ocr] local evidence retained at %s\n", filepath.Join(artifacts, "evidence.json"))
		if err := localcheck.RequireSourceChecks(bundle); err != nil {
			return nil, err
		}
	} else {
		raw, err := readEvidenceFile(ctx, cc.RepoDir, opts.evidencePath, evidence.MaxBytes)
		if err != nil {
			return nil, fmt.Errorf("read evidence: %w", err)
		}
		bundle, err = evidence.Load(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("load evidence: %w", err)
		}
	}
	if err := bundle.Validate(resolution.ResolvedBase, resolution.ResolvedHead); err != nil {
		return nil, fmt.Errorf("evidence does not match the reviewed comparison: %w", err)
	}
	var excludes []string
	if cc.FileFilter != nil {
		excludes = cc.FileFilter.Exclude
	}
	bundle = bundle.FilterPaths(func(path string) bool { return behaviortask.IsAuthorizedSourcePath(path, excludes) })
	return &reviewEvidence{bundle: bundle, resolution: resolution}, nil
}
