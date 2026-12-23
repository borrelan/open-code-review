// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectorIdentityHashesActualExecutable(t *testing.T) {
	identity, err := collectorArtifactIdentity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		t.Fatal(err)
	}
	if identity.artifactSHA256 != hex.EncodeToString(hash.Sum(nil)) {
		t.Fatal("collector identity did not bind the actual running executable bytes")
	}
}

func TestConfigurationBindsCollectorArtifact(t *testing.T) {
	source := &snapshot{Dir: t.TempDir(), Files: map[string]treeFile{"rules.json": {Path: "rules.json"}}}
	fixtureWrite(t, source.Dir, "rules.json", `{"rules":[]}`)
	spec := CheckSpec{ID: "native", Tool: "lint", Category: "smells", Format: "sarif", Command: []string{"lint"}, ConfigFiles: []string{"rules.json"}, TimeoutSeconds: 120}
	profile := []byte(`{"schema_version":1}`)
	image := "sha256:" + strings.Repeat("c", 64)
	current := collectorIdentity{artifactSHA256: strings.Repeat("a", 64)}
	first, err := configuration(source, profile, spec, image, current)
	if err != nil {
		t.Fatal(err)
	}
	same, err := configuration(source, profile, spec, image, current)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := configuration(source, profile, spec, image, collectorIdentity{artifactSHA256: strings.Repeat("b", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if first == "" || first != same || first == changed {
		t.Fatal("configuration identity failed to distinguish collector artifacts while preserving unchanged reuse")
	}
	if _, err := configuration(source, profile, spec, image, collectorIdentity{}); err == nil {
		t.Fatal("missing collector artifact identity admitted")
	}
}

func TestCollectorArtifactHashRejectsNonregularOversizeAndCancellation(t *testing.T) {
	directory := t.TempDir()
	if _, err := collectorFileSHA256(t.Context(), directory); err == nil {
		t.Fatal("nonregular executable admitted")
	}
	path := filepath.Join(directory, "oversize")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	truncateErr := file.Truncate(maxCollectorArtifactBytes + 1)
	if err := errors.Join(truncateErr, file.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := collectorFileSHA256(t.Context(), path); err == nil {
		t.Fatal("oversized executable admitted")
	}
	fixtureWrite(t, directory, "regular", "actual artifact bytes")
	got, err := collectorFileSHA256(t.Context(), filepath.Join(directory, "regular"))
	if err != nil || got != digest([]byte("actual artifact bytes")) {
		t.Fatalf("regular artifact digest: %q %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := collectorFileSHA256(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("artifact hashing ignored cancellation: %v", err)
	}
}
