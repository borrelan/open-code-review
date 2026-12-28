// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package tool

import (
	"context"
	"errors"
)

// invalidReadOutput carries provider-owned invalidity without changing the
// historical nil-error text returned by Execute, including old-side prefixes.
type invalidReadOutput struct{ text string }

func (failure *invalidReadOutput) Error() string { return failure.text }
func invalidRead(text string) (string, error)    { return "", &invalidReadOutput{text: text} }

func legacyReadResult(result string, err error) (string, error) {
	var invalid *invalidReadOutput
	if errors.As(err, &invalid) {
		return err.Error(), nil
	}
	return result, err
}

// ExecuteObserved executes once and admits only successful native observations.
// A provider with a matching tool name cannot opt in through an interface.
func ExecuteObserved(ctx context.Context, provider Provider, args map[string]any) (string, bool, error) {
	var result string
	var err error
	var native = true
	switch selected := provider.(type) {
	case *FileReadProvider:
		result, err = selected.executeRead(ctx, args)
	case *FileReadDiffProvider:
		result, err = selected.executeRead(ctx, args)
	case *CodeSearchProvider:
		result, err = selected.executeRead(ctx, args)
	case *FileFindProvider:
		result, err = selected.executeRead(ctx, args)
	case *ASTSearchProvider:
		result, err = selected.Execute(ctx, args)
	case *EvidenceReadProvider:
		result, err = selected.Execute(ctx, args)
	default:
		native = false
		result, err = provider.Execute(ctx, args)
	}
	var invalid *invalidReadOutput
	valid := native && err == nil && ctx.Err() == nil
	if errors.As(err, &invalid) {
		result, err = legacyReadResult(result, err)
	}
	return result, valid, err
}
