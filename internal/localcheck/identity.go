// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxCollectorArtifactBytes int64 = 256 << 20

type collectorIdentity struct{ artifactSHA256 string }

func collectorArtifactIdentity(ctx context.Context) (collectorIdentity, error) {
	executable, err := os.Executable()
	if err != nil {
		return collectorIdentity{}, fmt.Errorf("locate collector executable: %w", err)
	}
	sha, err := collectorFileSHA256(ctx, executable)
	if err != nil {
		return collectorIdentity{}, fmt.Errorf("bind collector executable: %w", err)
	}
	return collectorIdentity{artifactSHA256: sha}, nil
}

type artifactReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r artifactReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func collectorFileSHA256(ctx context.Context, path string) (value string, retErr error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	before, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > maxCollectorArtifactBytes {
		return "", errors.New("collector executable must be a nonempty regular file at most 256 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { retErr = errors.Join(retErr, file.Close()) }()
	opened, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Size() < 1 || opened.Size() > maxCollectorArtifactBytes {
		return "", errors.New("collector executable changed before hashing")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(artifactReader{ctx, file}, maxCollectorArtifactBytes+1))
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	after, err := file.Stat()
	if err != nil {
		return "", err
	}
	if n > maxCollectorArtifactBytes || n != opened.Size() || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return "", errors.New("collector executable changed during hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
