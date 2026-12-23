// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/alibaba/open-code-review/internal/evidence"
)

const evidenceReadMaxBytes = 64 << 10

type EvidenceReadProvider struct {
	Bundle    *evidence.Bundle
	AllowPath func(string) bool
}

type evidenceCheckMetadata struct {
	Kind            string         `json:"kind"`
	Metadata        evidence.Check `json:"metadata"`
	FindingsOmitted int            `json:"findings_omitted"`
}

func (provider *EvidenceReadProvider) Tool() Tool { return EvidenceRead }

func (provider *EvidenceReadProvider) Execute(ctx context.Context, args map[string]any) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if provider.Bundle == nil {
		return "", fmt.Errorf("captured evidence is unavailable")
	}
	for key := range args {
		switch key {
		case "check_id", "finding_index", "document_path", "start_line", "end_line", "catalog", "offset", "limit":
		default:
			return "", fmt.Errorf("unknown evidence_read argument %q", key)
		}
	}
	readInteger := func(name string, fallback int) (int, error) {
		value, supplied := args[name]
		if !supplied {
			return fallback, nil
		}
		switch value.(type) {
		case int, float64:
			return ParseFileReadLine(name, value)
		default:
			return 0, fmt.Errorf("%s must be an integer", name)
		}
	}
	if value, supplied := args["catalog"]; supplied {
		catalog, valid := value.(bool)
		if !valid || !catalog {
			return "", fmt.Errorf("catalog must be true when supplied")
		}
		for _, selector := range []string{"check_id", "document_path", "finding_index", "start_line", "end_line"} {
			if _, supplied := args[selector]; supplied {
				return "", fmt.Errorf("catalog and detail selections are exclusive")
			}
		}
		offset, err := readInteger("offset", 0)
		if err != nil {
			return "", err
		}
		limit, err := readInteger("limit", 16)
		if err != nil {
			return "", err
		}
		if offset < 0 || limit < 1 || limit > 32 {
			return "", fmt.Errorf("catalog requires offset >= 0 and limit between 1 and 32")
		}
		bundle := provider.Bundle
		if provider.AllowPath != nil {
			bundle = bundle.FilterPaths(provider.AllowPath)
		}
		content, err := bundle.Catalog(offset, limit, evidenceReadMaxBytes)
		if err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if len(content) > evidenceReadMaxBytes {
			return "", fmt.Errorf("evidence catalog exceeds 64 KiB; request a smaller page")
		}
		return content, nil
	}
	for _, field := range []string{"offset", "limit"} {
		if _, supplied := args[field]; supplied {
			return "", fmt.Errorf("%s is only valid in catalog mode", field)
		}
	}
	readString := func(name string) (string, error) {
		value, supplied := args[name]
		if !supplied {
			return "", nil
		}
		text, valid := value.(string)
		if !valid || strings.TrimSpace(text) == "" {
			return "", fmt.Errorf("%s must be a nonblank string", name)
		}
		return text, nil
	}
	checkID, err := readString("check_id")
	if err != nil {
		return "", err
	}
	document, err := readString("document_path")
	if err != nil {
		return "", err
	}
	if (checkID == "") == (document == "") {
		return "", fmt.Errorf("select exactly one check_id or document_path")
	}
	index, err := readInteger("finding_index", -1)
	if err != nil {
		return "", err
	}
	start, err := readInteger("start_line", 0)
	if err != nil {
		return "", err
	}
	end, err := readInteger("end_line", 0)
	if err != nil {
		return "", err
	}
	if index < -1 {
		return "", fmt.Errorf("finding_index must be -1 or a nonnegative integer")
	}
	if checkID != "" {
		if _, supplied := args["start_line"]; supplied {
			return "", fmt.Errorf("line ranges only select captured documents")
		}
		if _, supplied := args["end_line"]; supplied {
			return "", fmt.Errorf("line ranges only select captured documents")
		}
	} else if index != -1 || start < 1 || end < start {
		return "", fmt.Errorf("documents require a one-based start_line/end_line range and no finding selection")
	}
	wholeCheck := checkID != "" && index == -1
	readBudget := evidenceReadMaxBytes
	if wholeCheck {
		// Operator-only logs must not consume the model's structured-result budget.
		readBudget = evidence.MaxBytes
	}
	content, err := provider.Bundle.Read(checkID, index, document, start, end, readBudget)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var selectedCheck evidence.Check
	if wholeCheck {
		if err := json.Unmarshal([]byte(content), &selectedCheck); err != nil {
			return "", fmt.Errorf("decode captured check: %w", err)
		}
		selectedCheck.Details = ""
		encoded, err := json.Marshal(selectedCheck)
		if err != nil {
			return "", fmt.Errorf("encode structured check: %w", err)
		}
		content = string(encoded)
	}
	if provider.AllowPath != nil {
		allowed := true
		allowFinding := func(finding evidence.Finding) {
			allowed = allowed && provider.AllowPath(finding.Path)
			for _, related := range finding.Related {
				allowed = allowed && provider.AllowPath(related.Path)
			}
		}
		// Authorize the canonical selection returned by Read so finding indices never shift under filtering.
		switch {
		case document != "":
			allowed = provider.AllowPath(document)
		case index >= 0:
			var finding evidence.Finding
			if err := json.Unmarshal([]byte(content), &finding); err != nil {
				return "", fmt.Errorf("decode captured finding: %w", err)
			}
			allowFinding(finding)
		default:
			for _, finding := range selectedCheck.Findings {
				allowFinding(finding)
			}
		}
		if !allowed {
			return "", fmt.Errorf("evidence selection is unavailable in the authorized source scope")
		}
	}
	if wholeCheck && len(content) > evidenceReadMaxBytes {
		metadata := selectedCheck
		metadata.Findings = nil
		encoded, err := json.Marshal(evidenceCheckMetadata{Kind: "check_metadata", Metadata: metadata, FindingsOmitted: len(selectedCheck.Findings)})
		if err != nil {
			return "", fmt.Errorf("encode check metadata: %w", err)
		}
		content = string(encoded)
	}
	if len(content) > evidenceReadMaxBytes {
		return "", fmt.Errorf("evidence selection exceeds 64 KiB; request a smaller selection")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return content, nil
}
