// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"fmt"

	"github.com/alibaba/open-code-review/internal/agent"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/evidence"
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
	if opts.evidencePath == "" {
		return nil, nil
	}
	if opts.from == "" && opts.commit == "" {
		return nil, fmt.Errorf("--evidence requires --from or --commit; workspace evidence has no immutable comparison head")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := readEvidenceFile(ctx, cc.RepoDir, opts.evidencePath, evidence.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("read evidence: %w", err)
	}
	bundle, err := evidence.Load(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("load evidence: %w", err)
	}
	resolution, err := agent.ResolveComparisonInput(ctx, agent.Args{
		RepoDir: cc.RepoDir, From: opts.from, To: opts.to, Commit: opts.commit, GitRunner: cc.GitRunner,
	})
	if err != nil {
		return nil, fmt.Errorf("resolve evidence comparison: %w", err)
	}
	if err := bundle.Validate(resolution.ResolvedBase, resolution.ResolvedHead); err != nil {
		return nil, fmt.Errorf("evidence does not match the reviewed comparison: %w", err)
	}
	return &reviewEvidence{bundle: bundle, resolution: resolution}, nil
}
