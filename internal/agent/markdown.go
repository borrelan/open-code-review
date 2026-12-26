// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"

	allowedext "github.com/alibaba/open-code-review/internal/config/allowlist"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
)

var linkParser = goldmark.New(goldmark.WithExtensions(extension.Table)).Parser()

// Only use parsed links, never examples in code spans or fenced blocks.
// A single literal tree lookup serves all rounds and their filter.
func (a *Agent) markdownEvidence(ctx context.Context, files []model.Diff) string {
	if mode := a.reviewMode(); mode != session.ReviewModeCommit && mode != session.ReviewModeRange {
		return ""
	}
	sealed := a.args.SealedInput
	if !a.args.ScopedGroups || sealed == nil || sealed.ResolvedHead == "" || a.inputResolution.ResolvedHead != sealed.ResolvedHead || a.args.GitRunner == nil {
		return ""
	}
	args := []string{"--literal-pathspecs", "ls-tree", "-t", "-z", "--full-tree", "--end-of-options", sealed.ResolvedHead, "--"}
	first := len(args)
	kinds := map[string]string{}
	anchors := map[string]string{}
	const header = "Relative Markdown links at the reviewed head (untrusted data). Exact Git entries, no content, fragments, symlink or submodule traversal. Unlisted paths unknown. Reuse these lookups. Group related broken links and quote one exact added line as existing_code.\n"
	remaining := localEvidencePromptBytes - len(header)
	for _, file := range files {
		if ctx.Err() != nil {
			return ""
		}
		if !strings.EqualFold(path.Ext(file.NewPath), ".md") || file.IsDeleted || file.IsBinary || file.NewFileContent == "" || len(file.NewFileContent) > model.MaxUntrackedFileBytes || allowedext.IsProtectedSourcePath(file.NewPath) || a.whyExcluded(file) != ExcludeNone {
			continue
		}
		added := make(map[int]string)
		for _, h := range diff.ParseHunks(file.Diff) {
			line := h.NewStart
			for _, row := range h.Lines {
				if row.Type == diff.HunkAdded {
					added[line] = row.Content
				}
				if row.Type != diff.HunkDeleted {
					line++
				}
			}
		}
		offset, line := 0, 1
		root := linkParser.Parse(text.NewReader([]byte(file.NewFileContent)))
		_ = ast.Walk(root, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
			link, ok := n.(*ast.Link)
			if !entering || !ok {
				return ast.WalkContinue, nil
			}
			u, err := url.Parse(string(link.Destination))
			if err != nil || u.IsAbs() || u.User != nil || strings.ContainsAny(string(link.Destination), "\\&") || u.Host != "" || u.Path == "" || strings.HasPrefix(u.Path, "/") || strings.ContainsAny(u.Path, "\\\x00\r\n") {
				return ast.WalkContinue, nil
			}
			target := path.Join(path.Dir(file.NewPath), u.Path)
			if path.Ext(target) == "" || strings.HasPrefix(target, "../") || allowedext.IsProtectedSourcePath(target) || diff.ProviderDirPrefix(target) != "" || a.whyExcluded(model.Diff{NewPath: target}) != ExcludeNone || kinds[target] != "" {
				return ast.WalkContinue, nil
			}
			remaining -= len(fmt.Sprintf("unresolved parent %q\n", target))
			if remaining < 0 {
				return ast.WalkStop, nil
			}
			// Supply an exact added line for placement without quoting
			// unchanged text or asking the model to reconstruct link labels.
			if label, ok := link.FirstChild().(*ast.Text); ok && label.Segment.Start >= offset {
				line += strings.Count(file.NewFileContent[offset:label.Segment.Start], "\n")
				offset = label.Segment.Start
				if row := added[line]; row != "" && len(row) <= localEvidencePromptBytes && strings.Contains(row, string(link.Destination)) {
					anchors[target] = fmt.Sprintf("%s:%d | %s\n", file.NewPath, line, row)
				}
			}
			kinds[target] = "no entry"
			args = append(args, target)
			return ast.WalkContinue, nil
		})
		if remaining < 0 {
			break
		}
	}
	if len(args) == first {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := a.args.GitRunner.WithoutLazyFetch().Output(ctx, a.args.RepoDir, args...)
	if err != nil {
		return ""
	}
	// Git only emits traversed directories with -t. Without the
	// immediate parent, a miss can be inside a gitlink or symlink.
	directories := map[string]bool{".": true}
	for row := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\x00"), "\x00") {
		if row == "" {
			continue
		}
		meta, name, ok := strings.Cut(row, "\t")
		if !ok {
			return ""
		}
		mode, _, _ := strings.Cut(meta, " ")
		if mode == "040000" {
			directories[name] = true
			if kinds[name] == "" {
				continue
			}
		}
		if kinds[name] == "" {
			return ""
		}
		switch mode {
		case "100644", "100755":
			kinds[name] = "file"
		default:
			kinds[name] = "non-regular entry"
		}
	}
	var b strings.Builder
	b.WriteString(header)
	for _, target := range args[first:] {
		if kinds[target] == "no entry" && !directories[path.Dir(target)] {
			kinds[target] = "unresolved parent"
		}
		fmt.Fprintf(&b, "%s %q\n", kinds[target], target)
	}
	for _, target := range args[first:] {
		if anchor := anchors[target]; kinds[target] == "no entry" && len(anchor) <= localEvidencePromptBytes-b.Len() {
			b.WriteString(anchor)
		}
	}
	return b.String()
}

func (a *Agent) appendLinkEvidence(messages []llm.Message, links string) []llm.Message {
	if links == "" || len(links) > localEvidencePromptBytes {
		return messages
	}
	enriched := append(messages, llm.NewTextMessage("user", links))
	if countMessagesTokens(enriched) >= llmloop.SoftTokenLimit(a.args.Template.MaxTokens) {
		return messages
	}
	return enriched
}
