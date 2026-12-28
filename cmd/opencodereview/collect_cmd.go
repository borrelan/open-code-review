// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/alibaba/open-code-review/internal/agent"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/gitcmd"
	"github.com/alibaba/open-code-review/internal/localcheck"
	"github.com/spf13/cobra"
)

func addCollectionFlags(cmd *cobra.Command, opts *reviewOptions, review bool) {
	if review {
		cmd.Flags().BoolVar(&opts.collectEvidence, "collect", false, "run isolated local checks before any model request (commit or range reviews)")
	}
	cmd.Flags().StringVar(&opts.analysisImage, "analysis-image", "", "locally installed analysis container image; resolved to an immutable image ID, never pulled")
	if !review {
		cmd.Flags().StringVar(&opts.checksProfile, "checks-profile", "", "requires --allow-project-commands, repository-relative check profile read from the policy revision (default: .opencodereview/checks.json, then discovery)")
	}
	cmd.Flags().StringVar(&opts.policyRef, "policy-ref", "", "trusted project-policy revision (default: resolved comparison base; use the PR target branch for incremental reviews)")
	cmd.Flags().StringVar(&opts.evidenceArtifacts, "evidence-artifacts", "", "directory for bounded analyzer reports and execution metadata")
	cmd.Flags().StringVar(&opts.reuseEvidence, "reuse-evidence", "", "reuse completed head checks from matching CI or prior local evidence only when source, image and check configuration match")
}

func validateCollectionOptions(opts reviewOptions) error {
	if !opts.collectEvidence {
		if opts.analysisImage != "" || opts.checksProfile != "" || opts.policyRef != "" || opts.evidenceArtifacts != "" || opts.reuseEvidence != "" {
			return errors.New("collection options require --collect")
		}
		return nil
	}
	if opts.from == "" && opts.commit == "" {
		return errors.New("--collect requires --from or --commit; workspace collection has no immutable comparison head")
	}
	if strings.TrimSpace(opts.analysisImage) == "" {
		return errors.New("--collect requires --analysis-image; project checks run only inside an isolated analysis container")
	}
	if opts.evidencePath != "" {
		return errors.New("--collect and --evidence are mutually exclusive; use existing matching evidence to avoid rerunning checks")
	}
	if opts.resume != "" {
		return errors.New("--collect cannot be combined with --resume; retain the original bundle and resume with --evidence")
	}
	if strings.HasPrefix(opts.policyRef, "-") {
		return errors.New("--policy-ref must not start with '-'")
	}
	return nil
}

func validateCollectionHost(repo string) error {
	repo, err := absInputDir(repo)
	if err != nil {
		return err
	}
	repo, err = filepath.EvalSymlinks(repo)
	if err != nil {
		return err
	}
	info, err := os.Stat(repo)
	if err != nil || !info.IsDir() {
		return errors.New("collection repository must be a directory")
	}
	scope := repo
	for {
		if _, err := os.Lstat(filepath.Join(scope, ".git")); err == nil {
			return localcheck.ValidateHostGit(scope)
		} else if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(scope)
		if parent == scope {
			return localcheck.ValidateHostGit(repo)
		}
		scope = parent
	}
}

func resolveEvidencePolicy(ctx context.Context, repo string, opts reviewOptions, resolution *diff.InputResolution) (string, error) {
	if opts.policyRef == "" {
		return resolution.ResolvedBase, nil
	}
	if strings.HasPrefix(opts.policyRef, "-") {
		return "", errors.New("--policy-ref must not start with '-'")
	}
	runner, err := gitcmd.New(1).ForAnalysis(ctx, repo)
	if err != nil {
		return "", fmt.Errorf("resolve policy Git view: %w", err)
	}
	raw, err := runner.WithoutLazyFetch().Output(ctx, repo, "rev-parse", "--verify", "--end-of-options", opts.policyRef+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve --policy-ref: %w", err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func newCollectCommand() *cobra.Command {
	var opts reviewOptions
	opts.collectEvidence = true
	var allowProjectCommands bool
	cmd := &cobra.Command{
		Use: "collect [flags]", Short: "Collect project checks into a revision-bound review snapshot without an LLM",
		Long: "Run checks in a credential-free, network-isolated analysis container against immutable Git snapshots. " +
			"Use fixed source-only analyzers by default, compare findings with the base, and retain failed or unavailable checks explicitly. " +
			"The resulting evidence informs a model review; analyzer findings are not published as review comments.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := interruptContextWithForcedExit(cmd.Context())
			defer stop()
			opts.to = normalizeDiffTarget(opts.from, opts.to, opts.commit)
			if err := validateDiffMode(opts.from, opts.to, opts.commit); err != nil {
				return err
			}
			if err := validateCollectionOptions(opts); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := validateCollectionHost(opts.repoDir); err != nil {
				return err
			}
			repo, err := resolveRepoDir(opts.repoDir)
			if err != nil {
				return err
			}
			if err := requireGitRepo(repo); err != nil {
				return err
			}
			if err := validateReviewRefs(repo, opts); err != nil {
				return err
			}
			runner := gitcmd.New(1)
			resolution, err := agent.ResolveComparisonInput(ctx, agent.Args{RepoDir: repo, From: opts.from, To: opts.to, Commit: opts.commit, GitRunner: runner})
			if err != nil {
				return fmt.Errorf("resolve collection comparison: %w", err)
			}
			policy, err := resolveEvidencePolicy(ctx, repo, opts, resolution)
			if err != nil {
				return err
			}
			existing, err := readReusableEvidence(ctx, repo, opts.reuseEvidence)
			if err != nil {
				return err
			}
			bundle, err := localcheck.Collect(ctx, localcheck.Options{
				RepoDir: repo, BaseSHA: resolution.ResolvedBase, HeadSHA: resolution.ResolvedHead,
				AllowProjectCommands: allowProjectCommands, PolicySHA: policy, Image: opts.analysisImage, ProfilePath: opts.checksProfile,
				ArtifactsDir: opts.evidenceArtifacts, Runner: runner, Existing: existing,
			})
			if err != nil {
				return fmt.Errorf("collect local evidence: %w", err)
			}
			return writeEvidenceBundle(ctx, bundle, opts.outputPath)
		},
	}
	addRepoFlag(cmd, &opts.repoDir)
	addDiffFlags(cmd, &opts.from, &opts.to, &opts.commit)
	addCollectionFlags(cmd, &opts, false)
	cmd.Flags().BoolVar(&allowProjectCommands, "allow-project-commands", false, "allow execution of repository code in sandboxed standalone collection, including project profiles and discovered build tools")
	addOutputPathFlag(cmd, &opts.outputPath)
	return cmd
}

func readReusableEvidence(ctx context.Context, repo, input string) (*evidence.Bundle, error) {
	if input == "" {
		return nil, nil
	}
	raw, err := readEvidenceFile(ctx, repo, input, evidence.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("read reusable evidence: %w", err)
	}
	bundle, err := evidence.Load(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("load reusable evidence: %w", err)
	}
	return bundle, nil
}

func writeEvidenceBundle(ctx context.Context, bundle *evidence.Bundle, output string) (retErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bundle == nil {
		return errors.New("local checks produced no evidence bundle")
	}
	if err := bundle.Validate(bundle.BaseSHA, bundle.HeadSHA); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > evidence.MaxBytes {
		return fmt.Errorf("indented evidence JSON exceeds %d bytes", evidence.MaxBytes)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	out, closeOut, err := resolveOutputWriter(output, "json")
	if err != nil {
		return err
	}
	defer func() {
		if err := closeOut(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close evidence output: %w", err))
		}
	}()
	written, err := out.Write(raw)
	if err != nil {
		return fmt.Errorf("write evidence JSON: %w", err)
	}
	if written != len(raw) {
		return fmt.Errorf("write evidence JSON: %w", io.ErrShortWrite)
	}
	return nil
}
