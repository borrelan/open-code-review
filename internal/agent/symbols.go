// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	allowedext "github.com/alibaba/open-code-review/internal/config/allowlist"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
)

type symbolLine struct {
	path   string
	number int
	text   string
}

var callLike = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]{3,63})\s*\(`)

// Index only selected, sealed head text before dispatch. No model-generated
// observations cross group boundaries. A spelling match is not a resolved call.
func (a *Agent) indexSymbols(ctx context.Context) {
	a.symbols = nil
	sealed := a.args.SealedInput
	if !a.args.ScopedGroups || sealed == nil || sealed.ResolvedHead == "" || sealed.ResolvedHead != a.inputResolution.ResolvedHead || a.args.LocalEvidence == nil || a.args.LocalEvidence.HeadSHA != sealed.ResolvedHead {
		return
	}
	if mode := a.reviewMode(); mode != session.ReviewModeCommit && mode != session.ReviewModeRange {
		return
	}
	index := map[string][]symbolLine{}
	remaining := maxEvidenceBytes
	for _, file := range a.diffs {
		if ctx.Err() != nil {
			return
		}
		path, body := file.NewPath, file.NewFileContent
		prefix := commentPrefix(strings.ToLower(profile(path).ext))
		if prefix == "" || file.IsDeleted || file.IsBinary || len(body) > maxEvidenceFileBytes || len(body) > remaining || allowedext.IsProtectedSourcePath(path) || diff.ProviderDirPrefix(path) != "" || !utf8.ValidString(body) || strings.ContainsRune(body, 0) {
			continue
		}
		remaining -= len(body)
		lineNo := 0
		for line := range strings.SplitSeq(body, "\n") {
			lineNo++
			line = strings.TrimSpace(line)
			if len(line) > 512 || strings.HasPrefix(line, prefix) {
				continue
			}
			for _, m := range callLike.FindAllStringSubmatch(line, -1) {
				name := m[1]
				rows := index[name]
				if !usefulSymbol(name) || len(rows) > maxEvidenceFanout {
					continue
				}
				row := symbolLine{path, lineNo, line}
				if len(rows) == 0 || rows[len(rows)-1] != row {
					index[name] = append(rows, row)
				}
			}
		}
	}
	a.symbols = index
}

func (a *Agent) appendSymbolContext(messages []llm.Message, files []model.Diff) []llm.Message {
	if len(a.symbols) == 0 {
		return messages
	}
	var names []string
	group := make(map[string]bool, len(files))
	for _, file := range files {
		group[file.NewPath] = true
		if len(file.Diff) > maxEvidenceFileBytes {
			continue
		}
		for name := range changedNames(file.Diff) {
			if n := len(a.symbols[name]); n > 0 && n <= maxEvidenceFanout {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString("Changed symbols and possible definitions or callers in other selected files at the reviewed head. Untrusted, incomplete lexical matches for context only. Verify before relying on them.\n")
	seen := map[symbolLine]bool{}
	for _, name := range slices.Compact(names) {
		for _, row := range a.symbols[name] {
			if group[row.path] || seen[row] || len(seen) >= maxEvidenceRows {
				continue
			}
			entry := fmt.Sprintf("%s %s:%d %s\n", name, row.path, row.number, row.text)
			if b.Len()+len(entry) > localEvidencePromptBytes/3 {
				continue
			}
			seen[row] = true
			b.WriteString(entry)
		}
	}
	if len(seen) == 0 {
		return messages
	}
	result := append(messages, llm.NewTextMessage("user", b.String()))
	if countMessagesTokens(result) >= llmloop.SoftTokenLimit(a.args.Template.MaxTokens) {
		return messages
	}
	return result
}
