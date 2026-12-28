// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

func diagnosticDetails(result execution) string {
	const limit = 16 << 10
	const stdoutLabel = "stdout:\n"
	const stderrLabel = "\nstderr:\n"
	budget := (limit - len(stdoutLabel) - len(stderrLabel)) / 2
	sanitize := func(raw string) string {
		raw = ansi.Strip(strings.ToValidUTF8(raw, "\uFFFD"))
		raw = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) && r != '\n' && r != '\t' {
				return -1
			}
			return r
		}, raw)
		return truncateUTF8(raw, budget)
	}
	return stdoutLabel + sanitize(string(result.Raw)) + stderrLabel + sanitize(result.Stderr)
}

func truncateUTF8(raw string, limit int) string {
	if len(raw) > limit {
		raw = raw[:limit]
		for !utf8.ValidString(raw) {
			raw = raw[:len(raw)-1]
		}
	}
	return raw
}

func parseVersionHeader(stderr string) (string, string) {
	const prefix = "OCR_LOCALCHECK_VERSION="
	first, remaining, ok := strings.Cut(stderr, "\n")
	if !ok || !strings.HasPrefix(first, prefix) {
		return "", stderr
	}
	version := ansi.Strip(strings.ToValidUTF8(strings.TrimPrefix(first, prefix), "\uFFFD"))
	version = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, version)
	return strings.TrimSpace(truncateUTF8(version, 128)), remaining
}
