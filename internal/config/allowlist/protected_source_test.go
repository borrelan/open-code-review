// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package allowedext

import "testing"

func TestProtectedSourcePathsPreserveAnalysisBoundary(t *testing.T) {
	for _, path := range []string{".git-credentials", "home/.Docker/config.json", "nested/.aws/config", "nested/.ssh/config", ".gnupg/private", "credentials", ".env.example", "cert.pem", "service.key"} {
		if !IsProtectedSourcePath(path) {
			t.Errorf("credential source admitted: %s", path)
		}
	}
	for _, path := range []string{"src/credentials/package.go", "internal/credentials_loader.go", "docs/architecture.md", ".opencodereview/checks.json"} {
		if IsProtectedSourcePath(path) {
			t.Errorf("ordinary source rejected: %s", path)
		}
	}
	if IsSecretPath(".env.example") {
		t.Fatal("existing diff-selection template exception changed")
	}
}
