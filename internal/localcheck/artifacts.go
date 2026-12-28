// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func artifactDirectory(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("artifacts path must be an owned regular directory")
	}
	return os.MkdirTemp(path, "localcheck-")
}

func ownedArtifact(path string, raw []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, writeErr := f.Write(raw)
	closeErr := f.Close()
	if n != len(raw) && writeErr == nil {
		writeErr = errors.New("short artifact write")
	}
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() != int64(len(raw)) {
		return errors.New("artifact write verification failed")
	}
	return nil
}

func writeArtifacts(directory string, opts Options, source string, profile []byte, image string, spec CheckSpec, config, status string, result execution, collector collectorIdentity) error {
	if directory == "" {
		return nil
	}
	name := spec.ID + "-" + source
	var err error
	directory, err = os.MkdirTemp(directory, name+"-")
	if err != nil {
		return err
	}
	if err := ownedArtifact(filepath.Join(directory, name+".report"), result.Raw); err != nil {
		return err
	}
	metadata := struct {
		SourceSHA               string    `json:"source_sha"`
		BaseSHA                 string    `json:"base_sha"`
		HeadSHA                 string    `json:"head_sha"`
		PolicySHA               string    `json:"policy_sha"`
		ImageID                 string    `json:"image_id"`
		ProfileSHA256           string    `json:"profile_sha256"`
		ConfigSHA256            string    `json:"config_sha256"`
		ReportSHA256            string    `json:"report_sha256"`
		Check                   CheckSpec `json:"check"`
		Status                  string    `json:"status"`
		ExitCode                int       `json:"exit_code"`
		Stderr                  string    `json:"stderr"`
		TimedOut                bool      `json:"timed_out"`
		Overflow                bool      `json:"overflow"`
		Version                 string    `json:"version"`
		CollectorArtifactSHA256 string    `json:"collector_artifact_sha256"`
	}{source, opts.BaseSHA, opts.HeadSHA, opts.PolicySHA, image, digest(profile), config, digest(result.Raw), spec, status, result.ExitCode, result.Stderr, result.TimedOut, result.Overflow, result.Version, collector.artifactSHA256}
	raw, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return fmt.Errorf("encode execution metadata: %w", err)
	}
	return ownedArtifact(filepath.Join(directory, name+".execution.json"), raw)
}
