// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import "testing"

func TestUnavailableASTSearchIsNotAdvertised(t *testing.T) {
	definitions, err := loadToolDefs([]string{"file_read", "ast_search"})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	selected := availableCodeToolDefs(definitions, t.TempDir())
	if len(selected) != 1 || selected[0].Function.Name != "file_read" {
		t.Fatalf("unavailable optional tool remained advertised: %+v", selected)
	}
	if len(definitions) != 2 || definitions[1].Function.Name != "ast_search" {
		t.Fatal("availability selection mutated the canonical tool catalog")
	}
}
