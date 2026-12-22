// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/alibaba/open-code-review/internal/agent"
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/spf13/cobra"
)

func newEvidenceCommand() *cobra.Command {
	var opts reviewOptions
	var reports []string
	var configPath string
	cmd := &cobra.Command{
		Use:   "evidence [flags]",
		Short: "Import SARIF reports into revision-bound evidence JSON",
		Long: "Import existing SARIF reports for a commit or branch comparison without running analyzers or an LLM. " +
			"Revision and configuration bindings are producer-supplied claims; they do not authenticate analyzer execution, report freshness, or coverage. " +
			"Run project checks on the exact source and configuration in CI or a sandbox before importing their reports.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) (retErr error) {
			ctx := cmd.Context()
			if err := ctx.Err(); err != nil {
				return err
			}
			opts.to = normalizeDiffTarget(opts.from, opts.to, opts.commit)
			if err := validateDiffMode(opts.from, opts.to, opts.commit); err != nil {
				return err
			}
			if opts.from == "" && opts.commit == "" {
				return errors.New("evidence requires --from or --commit; workspace mode is not supported")
			}
			if len(reports) == 0 {
				return errors.New("at least one --sarif report is required")
			}
			hasConfig := cmd.Flags().Changed("config-file")
			if hasConfig && len(reports) != 1 {
				return errors.New("--config-file requires exactly one --sarif input")
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			repo, err := resolveRepoDir(opts.repoDir)
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := requireGitRepo(repo); err != nil {
				return err
			}
			for _, refs := range []reviewOptions{{from: opts.from}, {to: opts.to}, {commit: opts.commit}} {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := validateReviewRefs(repo, refs); err != nil {
					return err
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			resolution, err := agent.ResolveComparisonInput(ctx, agent.Args{RepoDir: repo, From: opts.from, To: opts.to, Commit: opts.commit})
			if ctxErr := ctx.Err(); ctxErr != nil {
				return errors.Join(ctxErr, err)
			}
			if err != nil {
				return fmt.Errorf("resolve evidence comparison: %w", err)
			}
			var configSHA string
			if hasConfig {
				raw, err := readEvidenceFile(ctx, repo, configPath, 1<<20)
				if err != nil {
					return fmt.Errorf("read analyzer configuration: %w", err)
				}
				sum := sha256.Sum256(raw)
				configSHA = hex.EncodeToString(sum[:])
			}
			var checks []evidence.Check
			var bundle *evidence.Bundle
			for _, report := range reports {
				raw, err := readEvidenceFile(ctx, repo, report, evidence.MaxBytes)
				if err != nil {
					return fmt.Errorf("read SARIF report: %w", err)
				}
				imported, err := evidence.FromSARIF(raw)
				if err != nil {
					return fmt.Errorf("parse SARIF report %q: %w", report, err)
				}
				for i := range imported {
					imported[i].ConfigSHA256 = configSHA
				}
				checks = append(checks, imported...)
				bundle, err = evidence.New(resolution.ResolvedBase, resolution.ResolvedHead, checks)
				if err != nil {
					return fmt.Errorf("build evidence bundle: %w", err)
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			encoded, err := json.MarshalIndent(bundle, "", "  ")
			if err != nil {
				return fmt.Errorf("encode evidence JSON: %w", err)
			}
			encoded = append(encoded, '\n')
			if len(encoded) > evidence.MaxBytes {
				return fmt.Errorf("indented evidence JSON exceeds %d bytes", evidence.MaxBytes)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			out, closeOut, err := resolveOutputWriter(opts.outputPath, "json")
			if err != nil {
				return err
			}
			defer func() {
				if err := closeOut(); err != nil {
					retErr = errors.Join(retErr, fmt.Errorf("close evidence output: %w", err))
				}
			}()
			written, err := out.Write(encoded)
			if err != nil {
				return fmt.Errorf("write evidence JSON: %w", err)
			}
			if written != len(encoded) {
				return fmt.Errorf("write evidence JSON: %w", io.ErrShortWrite)
			}
			return nil
		},
	}
	addRepoFlag(cmd, &opts.repoDir)
	addDiffFlags(cmd, &opts.from, &opts.to, &opts.commit)
	cmd.Flags().StringArrayVar(&reports, "sarif", nil, "SARIF report to import (repeatable; relative paths resolve from the repository root)")
	cmd.Flags().StringVar(&configPath, "config-file", "", "analyzer configuration to hash as producer-supplied metadata (one SARIF input only; relative to repository root)")
	addOutputPathFlag(cmd, &opts.outputPath)
	return cmd
}

func readEvidenceFile(ctx context.Context, repo, path string, limit int64) (raw []byte, retErr error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path == "" {
		return nil, errors.New("input file path must not be empty")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(repo, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input %q must be a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("input %q exceeds %d bytes", path, limit)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close input %q: %w", path, err))
		}
	}()
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened input %q: %w", path, err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("input %q must remain the same regular file", path)
	}
	if opened.Size() > limit {
		return nil, fmt.Errorf("input %q exceeds %d bytes", path, limit)
	}
	raw, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("input %q exceeds %d bytes", path, limit)
	}
	return raw, nil
}
