// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/model"
)

const localEvidencePromptBytes = 12 * 1024

func (a *Agent) appendLocalEvidence(messages []llm.Message, files []model.Diff) []llm.Message {
	return fitLocalEvidence(messages, files, a.args.LocalEvidence, llmloop.PromptTokenLimit(a.args.Template.MaxTokens))
}

func fitLocalEvidence(messages []llm.Message, files []model.Diff, bundle *evidence.Bundle, limit int) []llm.Message {
	if bundle == nil {
		return messages
	}
	paths := make([]string, 0, len(files))
	for _, file := range files {
		paths = append(paths, effectivePath(file))
	}
	budget := localEvidencePromptBytes
	if limit > 0 {
		remaining := limit - countMessagesTokens(messages)
		if remaining <= 0 {
			return messages
		}
		budget = min(budget, remaining*2)
	}
	for budget > 0 {
		context := bundle.Context(paths, budget)
		if context == "" {
			return messages
		}
		candidate := append(append([]llm.Message(nil), messages...), llm.NewTextMessage("user", context))
		if limit <= 0 || countMessagesTokens(candidate) <= limit {
			return candidate
		}
		budget /= 2
	}
	return messages
}
