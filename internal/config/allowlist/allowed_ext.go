// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package allowedext provides file-level filtering for code review:
// an extension allowlist (which file types to review) and a path-based
// exclude list (which files to skip regardless of extension).
//
// # The default_exclude_patterns.json format
//
// The shared file and scan_exclude_patterns.json each hold a JSON array of strings, each one a glob exclude pattern.
// Supported wildcard syntax (as implemented by the doublestar library):
//
//	"*"        matches any character within a single path segment (never crosses /)
//	           e.g. "*_test.go" matches "foo_test.go" but not "pkg/foo_test.go"
//
//	"**"       matches zero or more path segments (may cross /)
//	           e.g. "**/*_test.go" matches both "foo_test.go" and "a/b/c_test.go"
//
//	"{a,b,c}"  brace expansion, matches any one of the alternatives
//	           e.g. "**/*.{js,ts}" matches .js and .ts files at any depth
//
// Combined examples:
//
//	"**/*_test.go"                 — Go test files at any depth
//	"**/src/test/java/**/*.java"   — everything under the standard Java test directory
//	"**/*.spec.{js,jsx,ts,tsx}"    — frontend spec test files at any depth
//	"*_test.go"                    — Go test files in the root directory only (does not cross directories)
package allowedext

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"

	"github.com/bmatcuk/doublestar/v4"
)

//go:embed supported_file_types.json
var defaultData []byte

//go:embed default_exclude_patterns.json
var excludeData []byte

//go:embed scan_exclude_patterns.json
var scanData []byte

var (
	supported map[string]bool
	initOnce  sync.Once
)

var (
	reviewPatterns  []string
	excludePatterns []string // raw patterns from JSON (may contain {a,b} syntax)
	excludeOnce     sync.Once
)

func initMap() {
	var exts []string
	if err := json.Unmarshal(defaultData, &exts); err != nil {
		panic("allowedext: failed to parse supported_file_types.json: " + err.Error())
	}
	supported = make(map[string]bool, len(exts))
	for _, e := range exts {
		supported[strings.ToLower(e)] = true
	}
}

func initExclude() {
	if err := json.Unmarshal(excludeData, &reviewPatterns); err != nil {
		panic("allowedext: failed to parse default_exclude_patterns.json: " + err.Error())
	}
	if err := json.Unmarshal(scanData, &excludePatterns); err != nil {
		panic("allowedext: failed to parse scan_exclude_patterns.json: " + err.Error())
	}
	for i, p := range reviewPatterns {
		reviewPatterns[i] = strings.ToLower(p)
	}

	for i, p := range excludePatterns {
		excludePatterns[i] = strings.ToLower(p)
	}
	excludePatterns = append(excludePatterns, reviewPatterns...)
}

// IsAllowedExt returns true when the given file extension is in the supported types list.
// The check is case-insensitive.
func IsAllowedExt(ext string) bool {
	initOnce.Do(initMap)
	return supported[strings.ToLower(ext)]
}

// IsScanExt keeps repository-wide scans focused on code.
func IsScanExt(ext string) bool {
	return IsAllowedExt(ext) && !strings.EqualFold(ext, ".md") && !strings.EqualFold(ext, ".markdown")
}

// IsReviewExcludedPath keeps changed tests in diff reviews while applying
// the shared generated, fixture, dependency and build path exclusions.
func IsReviewExcludedPath(path string) bool {
	excludeOnce.Do(initExclude)
	return matchesPath(path, reviewPatterns)
}

// IsExcludedPath also excludes tests for repository-wide scans.
func IsExcludedPath(path string) bool {
	excludeOnce.Do(initExclude)
	return matchesPath(path, excludePatterns)
}

func matchesPath(path string, patterns []string) bool {
	lowerPath := strings.ToLower(path)
	for _, pattern := range patterns {
		if matched, _ := doublestar.Match(pattern, lowerPath); matched {
			return true
		}
	}
	return false
}
