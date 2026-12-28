// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package session

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/ocrhome"
)

// ResumeState is the replayed, read-only checkpoint index for one prior session.
type ResumeState struct {
	SessionID        string
	RepoDir          string
	GitBranch        string
	Model            string
	ReviewMode       string
	DiffFrom         string
	DiffTo           string
	DiffCommit       string
	ScanPaths        []string
	HasScanPathScope bool
	Items            map[string]ResumeItem

	// Manifest is the parent run's coverage snapshot, carried only by the
	// session_end record. A nil Manifest means the parent's input identity cannot
	// be verified, not that the parent did no work.
	Manifest *RunManifest

	// Closed reports whether a session_end record was replayed. A session can
	// close without a manifest — legacy sessions predate manifests, and a run that
	// never froze one still writes session_end — so Closed is what tells an
	// interrupted parent apart from one that closed with nothing to verify.
	Closed bool

	// reusable caches the parent manifest's completed and reused fingerprints,
	// built on first use by ReusableItem. Reuse is decided on one goroutine
	// before any dispatch begins, so this needs no lock.
	reusable map[string]bool
	// Last range per side, indexed by exact path while loading and
	// restricted to failed manifest fingerprints before dispatch.
	retryReads map[string]retryFileReads
}

// ResumeItem is a completed file-level checkpoint, keyed by diff fingerprint.
type ResumeItem struct {
	FilePath    string
	OldPath     string
	NewPath     string
	Fingerprint string
	Comments    []model.LlmComment
	Questions   []string
}

// RetryRange is a locator, never a result or a coverage checkpoint.
type RetryRange struct {
	Start int `json:"start_line"`
	End   int `json:"end_line"`
}

type retryFileReads struct {
	old, current RetryRange
	fingerprint  string
}

func (s *ResumeState) indexRead(line []byte) {
	var call struct {
		Task      TaskType `json:"taskType"`
		Name      string   `json:"tool_name"`
		Arguments string   `json:"arguments"`
		OK        bool     `json:"ok"`
	}
	if json.Unmarshal(line, &call) != nil || call.Task != MainTask || call.Name != "file_read" || !call.OK {
		return
	}
	var args struct {
		RetryRange
		Path string `json:"file_path"`
		Side string `json:"side"`
	}
	if json.Unmarshal([]byte(call.Arguments), &args) != nil || args.Path == "" || args.Start < 0 || args.End < max(1, args.Start) {
		return
	}
	pair := s.retryReads[args.Path]
	switch args.Side {
	case "old":
		pair.old = args.RetryRange
	case "new", "":
		pair.current = args.RetryRange
	default:
		return
	}
	if s.retryReads == nil {
		s.retryReads = make(map[string]retryFileReads)
	}
	s.retryReads[args.Path] = pair
}

// RetryRanges is read-only during concurrent group dispatch. The caller
// must still authorize each read against the current pinned comparison.
func (s *ResumeState) RetryRanges(path, fingerprint string) (old, current RetryRange) {
	if s != nil && s.Closed && fingerprint != "" {
		if pair := s.retryReads[path]; pair.fingerprint == fingerprint {
			return pair.old, pair.current
		}
	}
	return
}

type resumeRecord struct {
	Type            string             `json:"type"`
	SessionID       string             `json:"sessionId"`
	Cwd             string             `json:"cwd"`
	GitBranch       string             `json:"gitBranch"`
	Model           string             `json:"model"`
	ReviewMode      string             `json:"reviewMode"`
	DiffFrom        string             `json:"diffFrom"`
	DiffTo          string             `json:"diffTo"`
	DiffCommit      string             `json:"diffCommit"`
	ScanPaths       *[]string          `json:"scanPaths"`
	FilePath        string             `json:"filePath"`
	OldPath         string             `json:"oldPath"`
	NewPath         string             `json:"newPath"`
	Fingerprint     string             `json:"fingerprint"`
	SourceSessionID string             `json:"sourceSessionId"`
	Error           string             `json:"error"`
	Comments        []model.LlmComment `json:"comments"`
	Questions       []string           `json:"questions,omitempty"`
	RunManifest     *RunManifest       `json:"run_manifest"`
}

// SessionFilePath returns the JSONL path for a persisted session.
func SessionFilePath(repoDir, sessionID string) (string, error) {
	if sessionID == "" {
		return "", fmt.Errorf("session id is required")
	}
	home, err := ocrhome.Dir()
	if err != nil {
		return "", fmt.Errorf("resolve OCR home: %w", err)
	}
	return filepath.Join(home, sessionSubDir, encodeRepoPath(repoDir), sessionID+".jsonl"), nil
}

// LoadResumeState replays a previous session JSONL into a fingerprint index. A
// record that cannot be parsed fails the load: with nothing to arbitrate coverage,
// a dropped line is indistinguishable from a checkpoint that was never written,
// and the pair it may have belonged to — a review_item_failed retracting an
// earlier done record — cannot be reconstructed from the rest of the file.
func LoadResumeState(repoDir, sessionID string) (*ResumeState, error) {
	return loadResumeState(repoDir, sessionID, false)
}

// LoadReviewResumeState replays a review session, dropping records it cannot
// parse. Review reuse is gated on the parent manifest rather than on these lines
// (see ReusableItem), so an unreadable checkpoint just means its file is reviewed
// again — which is what a corrupted checkpoint is supposed to do. Failing the
// whole load instead would turn one bad line into the loss of every other file's
// checkpoint.
func LoadReviewResumeState(repoDir, sessionID string) (*ResumeState, error) {
	return loadResumeState(repoDir, sessionID, true)
}

func loadResumeState(repoDir, sessionID string, skipUnparseable bool) (*ResumeState, error) {
	path, err := SessionFilePath(repoDir, sessionID)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open resume session %q: %w", sessionID, err)
	}
	defer f.Close()

	state := &ResumeState{
		SessionID: sessionID,
		RepoDir:   repoDir,
		Items:     make(map[string]ResumeItem),
	}
	reader := bufio.NewReader(f)
	for {
		line, readErr := reader.ReadBytes('\n')
		if readErr == io.EOF {
			// Bytes returned alongside EOF have no trailing newline: they are an
			// unterminated record from a torn write. Drop and stop without parsing.
			break
		}

		if len(line) > 0 {
			if err := state.applyResumeLine(line); err != nil && !skipUnparseable {
				return nil, err
			}
		}

		if readErr != nil {
			return nil, fmt.Errorf("read resume session %q: %w", sessionID, readErr)
		}
	}
	if state.SessionID == "" {
		state.SessionID = sessionID
	}
	return state, nil
}

// applyResumeLine folds one record into the index. It reports an unparseable
// line to the caller, which decides whether that is fatal.
func (s *ResumeState) applyResumeLine(line []byte) error {
	var rec resumeRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return fmt.Errorf("parse resume session %q: %w", s.SessionID, err)
	}

	switch rec.Type {
	case "session_start":
		s.applySessionStart(rec)
	case "tool_call":
		if !s.Closed && rec.SessionID != "" && rec.SessionID == s.SessionID {
			s.indexRead(line)
		}
	case "review_item_done", "review_item_reused":
		if rec.Fingerprint == "" {
			return nil
		}
		filePath := rec.FilePath
		if filePath == "" {
			filePath = rec.NewPath
		}
		s.Items[rec.Fingerprint] = ResumeItem{
			FilePath:    filePath,
			OldPath:     rec.OldPath,
			NewPath:     rec.NewPath,
			Fingerprint: rec.Fingerprint,
			Comments:    copyLlmComments(rec.Comments),
			Questions:   rec.Questions,
		}
	case "review_item_failed":
		if rec.Fingerprint != "" {
			delete(s.Items, rec.Fingerprint)
		}
	case "session_end":
		s.Closed = true
		// Last one wins: a session file holds at most one session_end, but
		// replaying a truncated write should not clear an earlier good one.
		if rec.RunManifest != nil {
			s.Manifest = rec.RunManifest
		}
		s.retainFailedReads(rec)
	}
	return nil
}

func (s *ResumeState) retainFailedReads(rec resumeRecord) {
	reads := s.retryReads
	s.retryReads = nil
	m := rec.RunManifest
	if len(reads) == 0 || rec.SessionID != s.SessionID || m == nil || m.SchemaVersion != ManifestSchemaVersion || m.Operation != OperationReview {
		return
	}
	if m.Input.ResolvedHead == "" || (m.Input.Mode != InputModeRange && m.Input.Mode != InputModeCommit) {
		return
	}
	s.retryReads = make(map[string]retryFileReads)
	for _, item := range m.Coverage.Failed {
		if pair, ok := reads[item.Path]; ok && item.Fingerprint != "" {
			if pair.fingerprint != "" && pair.fingerprint != item.Fingerprint {
				continue
			}
			pair.fingerprint = item.Fingerprint
			s.retryReads[item.Path] = pair
		}
	}
}

func (s *ResumeState) applySessionStart(rec resumeRecord) {
	// A new cycle must collect its own reads, even if only one side is read.
	s.retryReads = nil
	s.Closed = false
	s.Manifest = nil
	s.reusable = nil
	if rec.SessionID != "" {
		s.SessionID = rec.SessionID
	}
	if rec.Cwd != "" {
		s.RepoDir = rec.Cwd
	}
	s.GitBranch = rec.GitBranch
	s.Model = rec.Model
	s.ReviewMode = rec.ReviewMode
	s.DiffFrom = rec.DiffFrom
	s.DiffTo = rec.DiffTo
	s.DiffCommit = rec.DiffCommit
	if rec.ScanPaths != nil {
		s.ScanPaths = normalizeScanPaths(*rec.ScanPaths)
		s.HasScanPathScope = true
	}
}

// CompletedCount returns the number of file-level checkpoints replay recovered.
// Review reuse is narrower — see ReusableItem — while scan, having no manifest
// to consult, reuses exactly these.
func (s *ResumeState) CompletedCount() int {
	if s == nil {
		return 0
	}
	return len(s.Items)
}

// Item returns a copy of the checkpoint for fingerprint.
func (s *ResumeState) Item(fingerprint string) (ResumeItem, bool) {
	if s == nil {
		return ResumeItem{}, false
	}
	item, ok := s.Items[fingerprint]
	if !ok {
		return ResumeItem{}, false
	}
	item.Comments = copyLlmComments(item.Comments)
	item.Questions = append([]string(nil), item.Questions...)
	return item, true
}

// ReusableItem returns the checkpoint for fingerprint only if the parent
// manifest also recorded that fingerprint as completed or reused.
//
// The manifest is the single source of truth for coverage, so a checkpoint line
// alone is not enough: the parent froze its verdict per item, and a replayed
// record that the manifest does not vouch for is a record whose outcome the
// parent did not stand behind. This is also what makes a dropped
// review_item_failed line harmless here — the failure is recorded in the
// manifest too, and coverage never lies about it.
func (s *ResumeState) ReusableItem(fingerprint string) (ResumeItem, bool) {
	if s == nil || s.Manifest == nil {
		return ResumeItem{}, false
	}
	if s.reusable == nil {
		s.reusable = manifestReusableFingerprints(s.Manifest)
	}
	if !s.reusable[fingerprint] {
		return ResumeItem{}, false
	}
	return s.Item(fingerprint)
}

// manifestReusableFingerprints collects the fingerprints the parent manifest
// settled as completed or reused. Both count: a parent that itself resumed
// carries forward results it did not compute, and those are no less final.
func manifestReusableFingerprints(m *RunManifest) map[string]bool {
	out := make(map[string]bool, len(m.Coverage.Completed)+len(m.Coverage.Reused))
	for _, group := range [][]CoverageItem{m.Coverage.Completed, m.Coverage.Reused} {
		for _, item := range group {
			if item.Fingerprint != "" {
				out[item.Fingerprint] = true
			}
		}
	}
	return out
}

// ValidateOptions verifies that this session can be resumed in the requested
// review mode at all. It deliberately does not compare the ref text the user
// typed: `abc1234` and `abc1234def` can name the same commit while a ref whose
// name did not change can name a new one, so ref spellings are neither
// sufficient nor necessary evidence about the input. ValidateResume compares the
// resolved input identity instead.
func (s *ResumeState) ValidateOptions(opts SessionOptions) error {
	if s == nil {
		return nil
	}
	if opts.ReviewMode == "" {
		return fmt.Errorf("resume requires a review mode")
	}
	if s.ReviewMode == "" {
		return fmt.Errorf("resume session %q is missing review mode metadata", s.SessionID)
	}
	if s.ReviewMode != opts.ReviewMode {
		return fmt.Errorf("resume session review mode %q does not match current mode %q", s.ReviewMode, opts.ReviewMode)
	}
	switch opts.ReviewMode {
	case ReviewModeRange, ReviewModeCommit, ReviewModeWorkspace:
	default:
		return fmt.Errorf("resume mode %q is not supported", opts.ReviewMode)
	}
	return nil
}

// ValidateScanOptions verifies that the previous session was a full-file scan.
func (s *ResumeState) ValidateScanOptions(scanPaths []string) error {
	if s == nil {
		return nil
	}
	if s.ReviewMode == "" {
		return fmt.Errorf("resume session %q is missing review mode metadata", s.SessionID)
	}
	if s.ReviewMode != ReviewModeFullScan {
		return fmt.Errorf("resume session review mode %q does not match current mode %q", s.ReviewMode, ReviewModeFullScan)
	}
	current := normalizeScanPaths(scanPaths)
	if s.HasScanPathScope && !equalStringSlices(s.ScanPaths, current) {
		return fmt.Errorf("resume session scan path scope %q does not match current scope %q", formatScanScope(s.ScanPaths), formatScanScope(current))
	}
	return nil
}

func normalizeScanPaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	out := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "./")
		p = strings.TrimSuffix(filepath.ToSlash(p), "/")
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func formatScanScope(paths []string) string {
	if len(paths) == 0 {
		return "<whole repo>"
	}
	return strings.Join(paths, ",")
}

func copyLlmComments(in []model.LlmComment) []model.LlmComment {
	if len(in) == 0 {
		return nil
	}
	out := make([]model.LlmComment, len(in))
	copy(out, in)
	return out
}
