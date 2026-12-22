// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package allowedext

import (
	"path"
	"strings"
)

// IsProtectedSourcePath preserves the stricter credential boundary used by
// deep analysis and source execution. IsSecretPath's template exceptions remain
// available to existing diff selection; they do not grant sandbox file access.
func IsProtectedSourcePath(filePath string) bool {
	lower := strings.ToLower(filePath)
	base := path.Base(lower)
	if IsSecretPath(filePath) || base == ".git-credentials" || strings.HasSuffix("/"+lower, "/.docker/config.json") {
		return true
	}
	for component := range strings.SplitSeq(lower, "/") {
		switch component {
		case ".git", ".ssh", ".aws", ".gnupg":
			return true
		}
	}
	return base == ".env" || strings.HasPrefix(base, ".env.") || base == ".netrc" || base == ".npmrc" ||
		base == ".pypirc" || base == "credentials" || strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") ||
		strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx")
}
