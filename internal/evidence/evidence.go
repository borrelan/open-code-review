// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package evidence normalizes imported analyzer claims. Revision fields bind the
// producer's assertion; they do not authenticate where an analyzer executed.
package evidence

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	allowedext "github.com/alibaba/open-code-review/internal/config/allowlist"
)

const MaxBytes = 8 << 20

const (
	schemaVersion = 2
	maxChecks     = 128
	maxFindings   = 10000
)

type Bundle struct {
	SchemaVersion int        `json:"schema_version"`
	BaseSHA       string     `json:"base_sha"`
	HeadSHA       string     `json:"head_sha"`
	PolicySHA     string     `json:"policy_sha,omitempty"`
	Checks        []Check    `json:"checks"`
	Documents     []Document `json:"documents,omitempty"`
	excluded      exclusionCounts
}

type Check struct {
	ID           string    `json:"id,omitempty"`
	Category     string    `json:"category,omitempty"`
	Scope        string    `json:"scope,omitempty"`
	Summary      string    `json:"summary,omitempty"`
	Details      string    `json:"details,omitempty"`
	Baseline     *Baseline `json:"baseline,omitempty"`
	Tool         string    `json:"tool"`
	Version      string    `json:"version,omitempty"`
	ConfigSHA256 string    `json:"config_sha256,omitempty"`
	ReportSHA256 string    `json:"report_sha256"`
	Status       string    `json:"status"`
	Findings     []Finding `json:"findings"`
}

type Baseline struct {
	Revision     string `json:"revision"`
	Status       string `json:"status"`
	Version      string `json:"version"`
	ConfigSHA256 string `json:"config_sha256"`
	ReportSHA256 string `json:"report_sha256"`
	State        string `json:"state"`
	Reason       string `json:"reason"`
}

type Finding struct {
	RuleID        string     `json:"rule_id"`
	Path          string     `json:"path"`
	StartLine     int        `json:"start_line"`
	EndLine       int        `json:"end_line"`
	Level         string     `json:"level"`
	Message       string     `json:"message"`
	BaselineState string     `json:"baseline_state,omitempty"`
	Suppressed    bool       `json:"suppressed,omitempty"`
	Related       []Location `json:"related,omitempty"`
}

type Location struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

type Document struct {
	Path     string `json:"path"`
	Revision string `json:"revision"`
	SHA256   string `json:"sha256"`
	Content  string `json:"content"`
}

// CheckBudget bounds retained imports without repeatedly normalizing their prefix.
type CheckBudget struct{ checks, findings, bytes int }

func (b *CheckBudget) Add(checks []Check) error {
	for _, check := range checks {
		b.checks++
		b.findings += len(check.Findings)
		if b.checks > maxChecks {
			return errors.New("evidence exceeds 128 checks")
		}
		if b.findings > maxFindings {
			return errors.New("evidence exceeds 10000 findings")
		}
		raw, err := json.Marshal(check)
		if err != nil {
			return fmt.Errorf("encode evidence check: %w", err)
		}
		b.bytes += len(raw) + 1
		if b.bytes > MaxBytes {
			return errors.New("evidence exceeds 8 MiB")
		}
	}
	return nil
}

func New(base, head string, checks []Check) (*Bundle, error) {
	b := &Bundle{SchemaVersion: schemaVersion, BaseSHA: base, HeadSHA: head, Checks: checks}
	if err := b.Validate(base, head); err != nil {
		return nil, err
	}
	b = b.canonical()
	if err := b.Validate(base, head); err != nil {
		return nil, err
	}
	return b, nil
}

func Load(r io.Reader) (*Bundle, error) {
	if r == nil {
		return nil, errors.New("evidence reader is nil")
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read evidence: %w", err)
	}
	if len(raw) > MaxBytes {
		return nil, errors.New("evidence exceeds 8 MiB")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("evidence is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var b *Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("decode evidence: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing evidence JSON")
	}
	if b == nil {
		return nil, errors.New("evidence must be an object")
	}
	if b.SchemaVersion == 1 {
		var legacy struct {
			PolicySHA json.RawMessage `json:"policy_sha"`
			Documents json.RawMessage `json:"documents"`
			Checks    []struct {
				ID       json.RawMessage `json:"id"`
				Category json.RawMessage `json:"category"`
				Scope    json.RawMessage `json:"scope"`
				Summary  json.RawMessage `json:"summary"`
				Details  json.RawMessage `json:"details"`
				Baseline json.RawMessage `json:"baseline"`
				Findings []struct {
					Related json.RawMessage `json:"related"`
				} `json:"findings"`
			} `json:"checks"`
		}
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return nil, err
		}
		if legacy.PolicySHA != nil {
			return nil, errors.New("schema1 cannot declare policy SHA")
		}
		if legacy.Documents != nil {
			return nil, errors.New("schema1 cannot declare documents")
		}
		for _, c := range legacy.Checks {
			if c.ID != nil || c.Category != nil || c.Scope != nil || c.Summary != nil || c.Details != nil || c.Baseline != nil {
				return nil, errors.New("schema1 cannot declare check extensions")
			}
			for _, f := range c.Findings {
				if f.Related != nil {
					return nil, errors.New("schema1 cannot declare related locations")
				}
			}
		}
	}
	if err := b.Validate(b.BaseSHA, b.HeadSHA); err != nil {
		return nil, err
	}
	b = b.canonical()
	if err := b.Validate(b.BaseSHA, b.HeadSHA); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Bundle) Validate(base, head string) error {
	if b == nil {
		return errors.New("evidence bundle is nil")
	}
	if b.SchemaVersion != 1 && b.SchemaVersion != schemaVersion {
		return errors.New("unsupported evidence schema version")
	}
	if !revision(b.HeadSHA) || (b.BaseSHA != "" && !revision(b.BaseSHA)) {
		return errors.New("evidence requires full lowercase Git revisions")
	}
	if b.PolicySHA != "" && !revision(b.PolicySHA) {
		return errors.New("policy SHA must be a full lowercase Git revision")
	}
	if b.BaseSHA != base || b.HeadSHA != head {
		return errors.New("evidence revisions do not match review endpoints")
	}
	if err := validateChecks(b.Checks); err != nil {
		return err
	}
	for _, check := range b.Checks {
		baseline := check.Baseline
		if baseline == nil {
			continue
		}
		if b.BaseSHA == "" {
			if baseline.State != "not_applicable" || baseline.Revision != "" || baseline.Status != "skipped" || baseline.Version != "" || baseline.ConfigSHA256 != "" || baseline.ReportSHA256 != "" {
				return errors.New("root comparison cannot claim an executed baseline")
			}
			continue
		}
		if baseline.State == "not_applicable" || baseline.Revision != b.BaseSHA {
			return errors.New("baseline revision does not match the sealed comparison base")
		}
		if baseline.State == "comparable" && (check.Status != "completed" || baseline.Status != "completed" || check.Version == "" || check.Version == "unknown" || baseline.Version != check.Version || check.ConfigSHA256 == "" || baseline.ConfigSHA256 != check.ConfigSHA256 || baseline.ReportSHA256 == "") {
			return errors.New("comparable baseline requires completed checks with matching known configuration and version")
		}
		if baseline.State == "unavailable" && strings.TrimSpace(baseline.Reason) == "" {
			return errors.New("unavailable baseline requires a comparison reason")
		}
	}
	if b.SchemaVersion == 1 {
		if b.PolicySHA != "" {
			return errors.New("schema1 cannot contain policy SHA")
		}
		if len(b.Documents) > 0 {
			return errors.New("schema1 cannot contain documents")
		}
		for _, c := range b.Checks {
			if c.ID != "" || c.Category != "" || c.Scope != "" || c.Summary != "" || c.Details != "" || c.Baseline != nil {
				return errors.New("schema1 cannot contain check extensions")
			}
			for _, f := range c.Findings {
				if len(f.Related) > 0 {
					return errors.New("schema1 cannot contain related locations")
				}
			}
		}
	}
	if err := b.validateDocuments(); err != nil {
		return err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("encode evidence: %w", err)
	}
	if len(raw) > MaxBytes {
		return errors.New("evidence exceeds 8 MiB")
	}
	return nil
}

func validateChecks(checks []Check) error {
	if len(checks) > maxChecks {
		return errors.New("evidence exceeds 128 checks")
	}
	count := 0
	ids := make(map[string]Check)
	for i, c := range checks {
		if c.Baseline != nil {
			if err := c.Baseline.validate(); err != nil {
				return fmt.Errorf("check %d baseline: %w", i, err)
			}
		}
		if !text(c.ID, 128, false) || !text(c.Summary, 4096, true) || !text(c.Details, 16<<10, true) {
			return fmt.Errorf("check %d: invalid ID, summary or details", i)
		}
		switch c.Category {
		case "", "duplication", "smells", "types", "unused", "architecture", "contracts", "tests", "security", "performance":
		default:
			return errors.New("invalid check category")
		}
		switch c.Scope {
		case "", "unknown", "repository", "selected_files":
		default:
			return errors.New("invalid check scope")
		}
		if !text(c.Tool, 128, false) || strings.TrimSpace(c.Tool) == "" || !text(c.Version, 128, false) {
			return fmt.Errorf("check %d: invalid tool or version", i)
		}
		if !lowerHex(c.ReportSHA256, 64) || (c.ConfigSHA256 != "" && !lowerHex(c.ConfigSHA256, 64)) {
			return fmt.Errorf("check %d: invalid SHA256 digest", i)
		}
		if !validCheckStatus(c.Status) {
			return fmt.Errorf("check %d: invalid execution status", i)
		}
		count += len(c.Findings)
		if count > maxFindings {
			return errors.New("evidence exceeds 10000 findings")
		}
		for j, f := range c.Findings {
			if err := validateFinding(f); err != nil {
				return fmt.Errorf("check %d finding %d: %w", i, j, err)
			}
		}
		if c.ID != "" {
			if previous, ok := ids[c.ID]; ok {
				// The entire normalized payload must agree; report identity alone
				// cannot alias a changed execution claim or diagnostic.
				a := (&Bundle{SchemaVersion: schemaVersion, Checks: []Check{previous}}).canonical().Checks[0]
				b := (&Bundle{SchemaVersion: schemaVersion, Checks: []Check{c}}).canonical().Checks[0]
				first, _ := json.Marshal(a)
				second, _ := json.Marshal(b)
				if !bytes.Equal(first, second) {
					return errors.New("conflicting duplicate check ID")
				}
			} else {
				ids[c.ID] = c
			}
		}
	}
	return nil
}

func validCheckStatus(status string) bool {
	switch status {
	case "completed", "failed", "unknown", "unavailable", "skipped":
		return true
	default:
		return false
	}
}

func (b *Baseline) validate() error {
	if (b.Revision != "" && !revision(b.Revision)) || !validCheckStatus(b.Status) || !text(b.Version, 128, false) || !text(b.Reason, 1024, true) {
		return errors.New("invalid baseline revision, status, version or reason")
	}
	if (b.ConfigSHA256 != "" && !lowerHex(b.ConfigSHA256, 64)) || (b.ReportSHA256 != "" && !lowerHex(b.ReportSHA256, 64)) {
		return errors.New("invalid baseline digest")
	}
	switch b.State {
	case "comparable", "unavailable", "not_applicable":
		return nil
	default:
		return errors.New("invalid baseline comparison state")
	}
}

func validateFinding(f Finding) error {
	if !text(f.RuleID, 256, false) || strings.TrimSpace(f.RuleID) == "" {
		return errors.New("invalid rule identifier")
	}
	if !safePath(f.Path) {
		return errors.New("invalid or secret source path")
	}
	if f.StartLine < 1 || f.EndLine < f.StartLine {
		return errors.New("invalid source line range")
	}
	if len(f.Related) > 128 {
		return errors.New("finding exceeds 128 related locations")
	}
	for _, loc := range f.Related {
		if !safePath(loc.Path) || loc.StartLine < 1 || loc.EndLine < loc.StartLine {
			return errors.New("invalid related source location")
		}
	}
	switch f.Level {
	case "none", "note", "warning", "error":
	default:
		return errors.New("invalid finding level")
	}
	if !text(f.Message, 4096, true) || strings.TrimSpace(f.Message) == "" {
		return errors.New("invalid finding message")
	}
	switch f.BaselineState {
	case "", "new", "unchanged", "updated", "absent":
	default:
		return errors.New("invalid baseline state")
	}
	return nil
}

func safePath(p string) bool {
	if !text(p, 4096, false) || p == "" || p == "." || strings.ContainsAny(p, `\:`) || path.IsAbs(p) || path.Clean(p) != p {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." || part == "." || part == "" || strings.EqualFold(part, ".git") {
			return false
		}
	}
	return !allowedext.IsSecretPath(p)
}

func text(s string, limit int, multiline bool) bool {
	if len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\r' || r == '\t')) {
			return false
		}
	}
	return true
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func revision(s string) bool { return lowerHex(s, 40) || lowerHex(s, 64) }

func (b *Bundle) canonical() *Bundle {
	out := &Bundle{SchemaVersion: b.SchemaVersion, BaseSHA: b.BaseSHA, HeadSHA: b.HeadSHA, PolicySHA: b.PolicySHA, Checks: make([]Check, len(b.Checks))}
	out.Documents = append([]Document(nil), b.Documents...)
	out.excluded = b.excluded
	sort.Slice(out.Documents, func(i, j int) bool { return out.Documents[i].Path < out.Documents[j].Path })
	for i, c := range b.Checks {
		out.Checks[i] = c
		if c.Baseline != nil {
			baseline := *c.Baseline
			out.Checks[i].Baseline = &baseline
		}
		findings := append([]Finding{}, c.Findings...)
		for j := range findings {
			findings[j].Related = canonicalLocations(findings[j].Related)
		}
		sort.Slice(findings, func(i, j int) bool { return compareFindings(findings[i], findings[j]) < 0 })
		unique := make([]Finding, 0, len(findings))
		for _, f := range findings {
			if len(unique) == 0 || compareFindings(unique[len(unique)-1], f) != 0 {
				unique = append(unique, f)
			}
		}
		out.Checks[i].Findings = unique
		if b.SchemaVersion != 1 && out.Checks[i].ID == "" {
			out.Checks[i].ID = generatedCheckID(out.Checks[i])
		}
	}
	keyed := make([]struct {
		check Check
		key   string
	}, len(out.Checks))
	for i := range out.Checks {
		raw, _ := json.Marshal(out.Checks[i])
		keyed[i].check = out.Checks[i]
		keyed[i].key = string(raw)
	}
	sort.Slice(keyed, func(i, j int) bool {
		if b.SchemaVersion == 1 {
			return keyed[i].key < keyed[j].key
		}
		return cmp.Or(cmp.Compare(keyed[i].check.Tool, keyed[j].check.Tool), cmp.Compare(keyed[i].key, keyed[j].key)) < 0
	})
	out.Checks = out.Checks[:0]
	for i, entry := range keyed {
		if b.SchemaVersion != 1 && i > 0 && keyed[i-1].key == entry.key {
			continue
		}
		out.Checks = append(out.Checks, entry.check)
	}
	return out
}

func compareFindings(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(a.RuleID, b.RuleID),
		cmp.Compare(a.Path, b.Path),
		cmp.Compare(a.StartLine, b.StartLine),
		cmp.Compare(a.EndLine, b.EndLine),
		cmp.Compare(a.Level, b.Level),
		cmp.Compare(a.Message, b.Message),
		cmp.Compare(a.BaselineState, b.BaselineState),
		cmp.Compare(strconv.FormatBool(a.Suppressed), strconv.FormatBool(b.Suppressed)),
		compareLocations(a.Related, b.Related),
	)
}

func (b *Bundle) Digest() string {
	if b == nil || b.Validate(b.BaseSHA, b.HeadSHA) != nil {
		return ""
	}
	raw, _ := json.Marshal(b.canonical())
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}
