// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestWideCatalogPaginationAndLookup(t *testing.T) {
	var checks []Check
	for i := 0; i < 32; i++ {
		c := sampleCheck()
		c.Tool = fmt.Sprintf("tool-%02d-", i) + strings.Repeat("x", 100)
		c.Details = "PRIVATE DETAIL"
		c.Summary = strings.Repeat("s", 300)
		checks = append(checks, c)
	}
	b, err := New(baseSHA, headSHA, checks)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		doc := policyDocument()
		doc.Path = fmt.Sprintf("docs/%d/", i) + strings.Repeat("long-directory/", 100) + "policy.md"
		b.Documents = append(b.Documents, doc)
	}
	if err := b.Validate(baseSHA, headSHA); err != nil {
		t.Fatal(err)
	}
	snapshot := b.Context(nil, 12288)
	if !strings.Contains(snapshot, `"error"`) || !strings.Contains(snapshot, "Use evidence_read with catalog:true to enumerate retained checks and documents.") {
		t.Fatalf("wide snapshot lacks discovery recovery: %s", snapshot)
	}
	before := b.Digest()
	seen := make(map[string]bool)
	offset := 0
	for pages := 0; pages < 40; pages++ {
		raw, err := b.Catalog(offset, 7, 2200)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > 2200 || strings.Contains(raw, "PRIVATE DETAIL") || strings.Contains(raw, "Review contracts.") || strings.Contains(raw, `"content"`) || strings.Contains(raw, `"findings":[`) {
			t.Fatal("catalog exceeded budget or exposed retained content")
		}
		var page catalogPage
		if err := json.Unmarshal([]byte(raw), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != 36 || page.Offset != offset || len(page.Items) < 1 || len(page.Items) > 7 {
			t.Fatalf("invalid page: %s", raw)
		}
		for _, item := range page.Items {
			key := item.Kind + item.CheckID + item.DocumentPath
			if seen[key] {
				t.Fatalf("catalog overlap at %s", key)
			}
			seen[key] = true
			switch item.Kind {
			case "check":
				if item.Tool == "" || item.Status != "completed" || item.Category != "unknown" {
					t.Fatal("lost check claim")
				}
				read, err := b.Read(item.CheckID, 0, "", 0, 0, 12288)
				if err != nil {
					t.Fatal(err)
				}
				var finding Finding
				if err := json.Unmarshal([]byte(read), &finding); err != nil || finding.RuleID != "R1" {
					t.Fatal("catalog identity does not resolve")
				}
			case "document":
				if _, err := b.Read("", -1, item.DocumentPath, 1, 1, 12288); err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatalf("unexpected kind %q", item.Kind)
			}
		}
		if page.NextOffset == nil {
			if len(seen) != 36 {
				t.Fatal("catalog enumeration lost retained items")
			}
			break
		}
		if *page.NextOffset != offset+len(page.Items) {
			t.Fatal("next_offset skips or repeats items")
		}
		offset = *page.NextOffset
	}
	if len(seen) != 36 || b.Digest() != before {
		t.Fatal("catalog enumeration incomplete or mutated bundle")
	}
}

func TestCatalogAdmissionAndBounds(t *testing.T) {
	c := sampleCheck()
	denied := c.Findings[0]
	denied.Path = "private/blocked.go"
	c.Findings = append(c.Findings, denied)
	b, err := New(baseSHA, headSHA, []Check{c})
	if err != nil {
		t.Fatal(err)
	}
	b.Documents = []Document{policyDocument()}
	filtered := b.FilterPaths(func(p string) bool { return strings.HasPrefix(p, "src/") })
	raw, err := filtered.Catalog(0, 32, 65536)
	if err != nil {
		t.Fatal(err)
	}
	var page catalogPage
	if err := json.Unmarshal([]byte(raw), &page); err != nil || page.Total != 1 || page.Excluded.Findings != 1 || page.Excluded.Documents != 1 || strings.Contains(raw, "private/") || strings.Contains(raw, "docs/policy") {
		t.Fatalf("catalog authorization: %s %v", raw, err)
	}
	for _, args := range []struct{ offset, limit, budget int }{{-1, 1, 1000}, {1, 1, 1000}, {2, 1, 1000}, {0, 0, 1000}, {0, 33, 1000}, {0, 1, 0}, {0, 1, 65537}, {0, 1, 20}} {
		if _, err := filtered.Catalog(args.offset, args.limit, args.budget); err == nil {
			t.Fatalf("invalid page admitted: %+v", args)
		}
	}
	empty, err := New(baseSHA, headSHA, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = empty.Catalog(0, 32, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, `"items":[]`) || !strings.Contains(raw, `"total":0`) || strings.Contains(raw, "next_offset") {
		t.Fatalf("empty catalog: %s", raw)
	}
	if _, err := empty.Catalog(1, 1, 1000); err == nil {
		t.Fatal("empty catalog accepted invalid offset")
	}
	var nilBundle *Bundle
	if _, err := nilBundle.Catalog(0, 1, 1000); err == nil {
		t.Fatal("nil catalog accepted")
	}
	legacy := &Bundle{SchemaVersion: 1, BaseSHA: baseSHA, HeadSHA: headSHA, Checks: []Check{sampleCheck()}}
	raw, err = legacy.Catalog(0, 1, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(raw), &page); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Read(page.Items[0].CheckID, 0, "", 0, 0, 12288); err != nil {
		t.Fatal("legacy generated catalog ID cannot be read")
	}
	if legacy.Checks[0].ID != "" {
		t.Fatal("catalog migrated legacy payload")
	}
}
