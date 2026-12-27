// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package sessiontest

import (
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/session"
)

func TestJournalProjectionIdentity(t *testing.T) {
	request := `{"type":"llm_request","filePath":"a.go","taskType":"main_task","request_no":1}` + "\n"
	response := `{"type":"llm_response","filePath":"a.go","taskType":"main_task","content":"first"}` + "\n"
	emptyError := `{"type":"llm_error","filePath":"a.go","taskType":"main_task","request_no":1,"error":""}` + "\n"
	next := strings.Replace(request, `"request_no":1`, `"request_no":2`, 1)
	for _, tc := range []struct {
		name, raw string
		invalid   bool
	}{
		{"sequential", request + response + next + strings.Replace(response, "first", "second", 1), false},
		{"response after empty error", request + emptyError + response, true},
		{"interleaved", request + next + response, true},
		{"duplicate identity", request + response + request, true},
		{"duplicate response", request + response + response, true},
		{"error after response", request + response + `{"type":"llm_error","filePath":"a.go","taskType":"main_task","request_no":1,"error":"failed"}`, true},
		{"different task", request + strings.Replace(request, `"main_task"`, `"analysis_task"`, 1) + response, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records, err := readJournal(strings.NewReader(tc.raw), "a.go")
			if (err != nil) != tc.invalid {
				t.Fatalf("records=%+v error=%v", records, err)
			}
			if !tc.invalid && records[session.MainTask][0].Response.Content != "first" {
				t.Fatal("wrong response")
			}
		})
	}
}
