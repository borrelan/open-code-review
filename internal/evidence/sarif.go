// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

type sarifDocument struct {
	Version                  string          `json:"version"`
	Runs                     []sarifRun      `json:"runs"`
	InlineExternalProperties json.RawMessage `json:"inlineExternalProperties"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name            string `json:"name"`
			Version         string `json:"version"`
			SemanticVersion string `json:"semanticVersion"`
			Rules           []struct {
				ID                   string `json:"id"`
				DefaultConfiguration struct {
					Level string `json:"level"`
				} `json:"defaultConfiguration"`
			} `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Invocations []struct {
		ExecutionSuccessful *bool `json:"executionSuccessful"`
	} `json:"invocations"`
	Artifacts []struct {
		Location sarifArtifact `json:"location"`
	} `json:"artifacts"`
	Results                        []sarifResult              `json:"results"`
	ExternalPropertyFileReferences json.RawMessage            `json:"externalPropertyFileReferences"`
	OriginalURIBaseIDs             map[string]json.RawMessage `json:"originalUriBaseIds"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
	Index     *int   `json:"index"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex *int            `json:"ruleIndex"`
	Rule      json.RawMessage `json:"rule"`
	Message   struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown"`
	} `json:"message"`
	Level            string            `json:"level"`
	BaselineState    string            `json:"baselineState"`
	Suppressions     []json.RawMessage `json:"suppressions"`
	Locations        []sarifLocation   `json:"locations"`
	RelatedLocations []sarifLocation   `json:"relatedLocations"`
}

type sarifLocation struct {
	PhysicalLocation *struct {
		ArtifactLocation sarifArtifact `json:"artifactLocation"`
		Region           struct {
			StartLine int  `json:"startLine"`
			EndLine   *int `json:"endLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

func FromSARIF(raw []byte) ([]Check, error) {
	if len(raw) > MaxBytes {
		return nil, errors.New("SARIF exceeds 8 MiB")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("SARIF is not valid UTF-8")
	}
	var doc sarifDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode SARIF: %w", err)
	}
	if doc.Version != "2.1.0" {
		return nil, errors.New("unsupported SARIF version")
	}
	if len(doc.Runs) == 0 || len(doc.Runs) > maxChecks {
		return nil, errors.New("SARIF requires 1 to 128 runs")
	}
	if present(doc.InlineExternalProperties) {
		return nil, errors.New("external SARIF properties are unsupported")
	}
	hash := sha256.Sum256(raw)
	report := hex.EncodeToString(hash[:])
	checks := make([]Check, 0, len(doc.Runs))
	count := 0
	for i, run := range doc.Runs {
		if present(run.ExternalPropertyFileReferences) || len(run.OriginalURIBaseIDs) > 0 {
			return nil, fmt.Errorf("run %d: external properties or URI base mappings are unsupported", i)
		}
		c := Check{Tool: run.Tool.Driver.Name, Version: run.Tool.Driver.Version, ReportSHA256: report, Status: "unknown", Findings: []Finding{}}
		if c.Version == "" {
			c.Version = run.Tool.Driver.SemanticVersion
		}
		allSuccessful := len(run.Invocations) > 0
		for _, inv := range run.Invocations {
			if inv.ExecutionSuccessful == nil {
				allSuccessful = false
				continue
			}
			if !*inv.ExecutionSuccessful {
				c.Status = "failed"
				allSuccessful = false
			}
		}
		if allSuccessful {
			c.Status = "completed"
		}
		for j, result := range run.Results {
			findings, err := run.findings(result)
			if err != nil {
				return nil, fmt.Errorf("run %d result %d: %w", i, j, err)
			}
			count += len(findings)
			if count > maxFindings {
				return nil, errors.New("SARIF exceeds 10000 findings")
			}
			c.Findings = append(c.Findings, findings...)
		}
		checks = append(checks, c)
	}
	if err := validateChecks(checks); err != nil {
		return nil, err
	}
	// The same normalizer serves imported and directly constructed evidence.
	return (&Bundle{SchemaVersion: schemaVersion, Checks: checks}).canonical().Checks, nil
}

func (run sarifRun) findings(result sarifResult) ([]Finding, error) {
	if present(result.Rule) {
		return nil, errors.New("external rule references are unsupported")
	}
	rule := result.RuleID
	ruleIndex := -1
	if result.RuleIndex != nil {
		i := *result.RuleIndex
		if i < 0 || i >= len(run.Tool.Driver.Rules) || run.Tool.Driver.Rules[i].ID == "" {
			return nil, errors.New("invalid rule index")
		}
		resolved := run.Tool.Driver.Rules[i].ID
		if rule != "" && rule != resolved {
			return nil, errors.New("rule identifier disagrees with rule index")
		}
		rule = resolved
		ruleIndex = i
	} else if rule != "" {
		for i, descriptor := range run.Tool.Driver.Rules {
			if descriptor.ID != rule {
				continue
			}
			if ruleIndex >= 0 {
				return nil, errors.New("ambiguous rule identifier")
			}
			ruleIndex = i
		}
	}
	if rule == "" {
		return nil, errors.New("missing rule identifier")
	}
	message := result.Message.Text
	if message == "" {
		message = result.Message.Markdown
	}
	level := result.Level
	if level == "" && ruleIndex >= 0 {
		level = run.Tool.Driver.Rules[ruleIndex].DefaultConfiguration.Level
	}
	if level == "" {
		level = "warning"
	}
	if len(result.Locations) == 0 {
		return nil, errors.New("result has no supported physical source location")
	}
	if len(result.Locations) > maxFindings {
		return nil, errors.New("result exceeds 10000 locations")
	}
	findings := make([]Finding, 0, len(result.Locations))
	if len(result.RelatedLocations) > 128 {
		return nil, errors.New("result exceeds 128 related locations")
	}
	var related []Location
	for _, location := range result.RelatedLocations {
		loc, err := run.location(location)
		if err != nil {
			return nil, err
		}
		related = append(related, loc)
	}
	for _, location := range result.Locations {
		loc, err := run.location(location)
		if err != nil {
			return nil, err
		}
		f := Finding{RuleID: rule, Path: loc.Path, StartLine: loc.StartLine, EndLine: loc.EndLine, Level: level, Message: message, BaselineState: result.BaselineState, Suppressed: len(result.Suppressions) > 0, Related: related}
		if err := validateFinding(f); err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	return findings, nil
}

func (run sarifRun) location(location sarifLocation) (Location, error) {
	physical := location.PhysicalLocation
	if physical == nil {
		return Location{}, errors.New("unsupported nonphysical source location")
	}
	p, err := run.sourcePath(physical.ArtifactLocation)
	if err != nil {
		return Location{}, err
	}
	start := physical.Region.StartLine
	end := start
	if physical.Region.EndLine != nil {
		end = *physical.Region.EndLine
	}
	if start < 1 || end < start {
		return Location{}, errors.New("invalid source line range")
	}
	return Location{Path: p, StartLine: start, EndLine: end}, nil
}

func (run sarifRun) sourcePath(artifact sarifArtifact) (string, error) {
	// SRCROOT asserts a repository-relative path; it never resolves a producer's
	// filesystem root. Declared mappings remain unsupported at the run boundary.
	if artifact.URIBaseID != "" && artifact.URIBaseID != "%SRCROOT%" {
		return "", errors.New("URI base mappings are unsupported")
	}
	if artifact.Index != nil {
		i := *artifact.Index
		if i < 0 || i >= len(run.Artifacts) {
			return "", errors.New("invalid artifact index")
		}
		resolved := run.Artifacts[i].Location
		if resolved.Index != nil || (resolved.URIBaseID != "" && resolved.URIBaseID != "%SRCROOT%") {
			return "", errors.New("indirect artifact/base mappings are unsupported")
		}
		if artifact.URI != "" && artifact.URI != resolved.URI {
			return "", errors.New("artifact URI disagrees with artifact index")
		}
		artifact = resolved
	}
	u, err := url.Parse(artifact.URI)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" || strings.ContainsAny(artifact.URI, "?#") {
		return "", errors.New("source URI must be a relative repository path")
	}
	decoded, err := url.PathUnescape(u.EscapedPath())
	if err != nil || !safePath(decoded) {
		return "", errors.New("invalid or secret source URI")
	}
	return decoded, nil
}

func present(raw json.RawMessage) bool {
	return len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" && string(raw) != "[]"
}
