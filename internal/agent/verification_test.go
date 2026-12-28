// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/alibaba/open-code-review/internal/behaviortask"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/gitcmd"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/tool"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerificationCounterfactuals(t *testing.T) {
	const verdict = `{"decisions":[{"id":"c-0","decision":"verified","change":"+return n < 10","witness":"Accept(10)","reason":"10 used to pass"}]}`
	for _, tc := range []struct{ name, patch, read, want string }{
		{"defect", "-return n <= 10\n+return n < 10", "Accept(10)", "verified"},
		{"unrelated edit", "-return n <= 10\n+return n < 10\n+log()", "Accept(10)", "verified"},
		{"fixed", "-return n <= 10\n+return 10 >= n", "Accept(10)", "unresolved"},
		{"missing caller", "-return n <= 10\n+return n < 10", "", "unresolved"},
		{"already present", " return n < 10\n+log()", "Accept(10)", "unresolved"},
		{"fabricated witness", "+return n < 10", "Accept(9)", "unresolved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := parseVerification(verdict, []model.LlmComment{{Path: "x"}}, []model.Diff{{NewPath: "x", Diff: "@@ -1 +1 @@\n" + tc.patch}}, []string{tc.read})
			if len(rows) != 1 || rows[0].Decision != tc.want {
				t.Fatalf("got %+v", rows)
			}
		})
	}
}

func TestVerificationRequiresCompleteAtomicDecisions(t *testing.T) {
	const row = `{"id":"c-0","decision":"disproven","reason":"fresh template per invocation"}`
	const other = `{"id":"c-1","decision":"unresolved","reason":"Is a template ever reused?"}`
	for _, test := range []struct {
		data string
		ok   bool
	}{
		{other + "," + row, true}, {row, false}, {row + "," + row, false}, {row + "," + strings.Replace(other, "c-1", "c-2", 1), false},
		{row + "," + strings.Replace(other, "unresolved", "approve", 1), false}, {row + "," + strings.Replace(other, `"id"`, `"id":"c-0","id"`, 1), false},
		{row + "," + strings.Replace(other, "Is a template ever reused?", " ", 1), false},
	} {
		got := parseVerification(`{"decisions":[`+test.data+`]}`, make([]model.LlmComment, 2), nil, nil)
		if (got != nil) != test.ok || test.ok && (got[0].Decision != "disproven" || got[1].Decision != "unresolved") {
			t.Fatal(test.data, got)
		}
	}
}

func TestVerificationPolicyUsesTrustedInstructions(t *testing.T) {
	text := verificationTasks([]model.LlmComment{
		{Content: "INJECT duplicate guard uses shared lock twice across layers, unused and untested."},
		{Category: "test"}, {Category: "performance"}, {Category: "documentation"}, {Category: "maintainability"},
	})
	for _, s := range []string{"reachable input", "synchronization", "upstream", "call sites", "architecture decision", "registration", "assertions", "allocation", "authoritative contract", "existing responsibility"} {
		if !strings.Contains(text, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(text, "INJECT") {
		t.Fatal("untrusted claim in system")
	}
}

func TestVerificationCacheScope(t *testing.T) {
	repo := initPreviewRepo(t)
	out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSpace(string(out))
	a := &Agent{}
	a.args.VerificationAccess, err = tool.NewComparisonCodeAccess(tool.RevisionReader(repo, head, gitcmd.New(1)), tool.RevisionReader(repo, "", gitcmd.New(1)))
	if err != nil {
		t.Fatal(err)
	}
	read := func(args string) llm.ToolCall {
		return llm.ToolCall{Function: llm.FunctionCall{Name: "file_read", Arguments: args}}
	}
	call := read(`{"file_path":"gone.go"}`)
	first, ok := a.verificationRead(t.Context(), call)
	if !ok || !strings.Contains(first, "package gone") {
		t.Fatal(first)
	}
	if _, ok := a.verificationRead(t.Context(), read(`{"file_path":"gone.go","side":"old"}`)); ok {
		t.Fatal("cross-side reuse")
	}
	for _, s := range []string{"../gone.go", ".env", ".aws/credentials", "a/../gone.go"} {
		if _, ok := a.verificationRead(t.Context(), read(fmt.Sprintf(`{"file_path":%q}`, s))); ok {
			t.Fatal(s)
		}
	}
	if _, ok := a.verificationRead(t.Context(), llm.ToolCall{Function: llm.FunctionCall{Name: "shell", Arguments: "{}"}}); ok {
		t.Fatal("unexpected tool")
	}
	if err := os.Rename(filepath.Join(repo, ".git"), filepath.Join(repo, "hidden")); err != nil {
		t.Fatal(err)
	}
	if cached, ok := a.verificationRead(t.Context(), call); !ok || cached != first {
		t.Fatal("lost observation")
	}
	other := &Agent{args: a.args}
	if _, ok := other.verificationRead(t.Context(), call); ok {
		t.Fatal("cache leaked between reviews")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok := a.verificationRead(ctx, call); ok {
		t.Fatal("cancelled read returned cached content")
	}
	a.args.Quick = true
	a.args.SealedInput = &diff.InputResolution{ResolvedHead: head, ResolvedBase: "before"}
	fingerprint := a.ruleConfigSHA256()
	a.args.SealedInput.ResolvedHead = "dependency-only-change"
	if fingerprint == a.ruleConfigSHA256() {
		t.Fatal("changed dependency reused old verification")
	}
}

func TestVerificationReadsAdmittedEvidenceIndices(t *testing.T) {
	repo := initPreviewRepo(t)
	access, err := tool.NewComparisonCodeAccess(tool.RevisionReader(repo, "HEAD", gitcmd.New(1)), tool.RevisionReader(repo, "", gitcmd.New(1)))
	if err != nil {
		t.Fatal(err)
	}
	bundle := testLocalEvidence(t, "VISIBLE_VERIFICATION_EVIDENCE")
	admitted := bundle.FilterPaths(func(path string) bool {
		return behaviortask.IsAuthorizedSourcePath(path, []string{"other.go"})
	})
	a := &Agent{args: Args{LocalEvidence: admitted, VerificationAccess: access}}
	call := func(args string) (string, bool) {
		return a.verificationRead(t.Context(), llm.ToolCall{Function: llm.FunctionCall{Name: "evidence_read", Arguments: args}})
	}
	catalog, ok := call(`{"catalog":true}`)
	if !ok || strings.Contains(catalog, "other.go") {
		t.Fatalf("catalog: %q %t", catalog, ok)
	}
	var page struct {
		Items []struct {
			CheckID string `json:"check_id"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(catalog), &page); err != nil || len(page.Items) != 1 || page.Items[0].CheckID == "" {
		t.Fatalf("catalog discovery: %s %v", catalog, err)
	}
	selection := fmt.Sprintf(`{"check_id":%q,"finding_index":0}`, page.Items[0].CheckID)
	first, ok := call(selection)
	if !ok || !strings.Contains(first, "VISIBLE_VERIFICATION_EVIDENCE") || strings.Contains(first, "OTHER_FILE_SENTINEL") {
		t.Fatalf("canonical finding read: %q %t", first, ok)
	}
	if cached, ok := call(selection); !ok || cached != first {
		t.Fatal("cached verification changed the admitted finding index")
	}
	if result, ok := call(fmt.Sprintf(`{"check_id":%q,"finding_index":1}`, page.Items[0].CheckID)); ok || result != "" {
		t.Fatal("verification retrieved an excluded finding")
	}
}

func TestVerificationTemplateLifetime(t *testing.T) {
	const claim = "Repeated application duplicates filter scope on the same template."
	const proposal = `{"decisions":[{"id":"c-0","decision":"verified","reason":"Twice on one template","change":"+t.filter += scope","witness":"apply(t); apply(t)"}]}`
	comments := []model.LlmComment{{Path: "scope.go", Content: claim, Category: "maintainability"}}
	for _, tc := range []struct{ name, caller, want string }{
		{"new object per call", "apply(newTemplate()); apply(newTemplate())", "unresolved"},
		{"shared owner", "apply(t); apply(t)", "verified"},
		{"unrelated edit", "log(); apply(t); apply(t)", "verified"},
		{"repaired", "apply(t); apply(newTemplate())", "unresolved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := []model.Diff{{NewPath: "scope.go", Diff: "@@ -1 +1 @@\n-t.filter = scope\n+t.filter += scope"}}
			got := parseVerification(proposal, comments, files, []string{tc.caller})
			if got[0].Decision != tc.want {
				t.Fatal(got)
			}
			self := strings.Replace(proposal, "apply(t); apply(t)", "t.filter += scope", 1)
			if parseVerification(self, comments, files, nil)[0].Decision != "unresolved" {
				t.Fatal("changed line alone is not proof of repeated execution")
			}
		})
	}
}

func TestVerificationContiguousWitness(t *testing.T) {
	const witness = "func preview() string {\n\tt := &template{}\n\tsetup(t)\n\tsetup(t)\n\treturn t.filter"
	const head = "File: caller.go\n9|func preview() string {\n10| t := &template{}\n11| setup(t)\n"
	const tail = "12| setup(t)\n13| return t.filter\n"
	for _, tc := range []struct {
		name    string
		results []string
		ok      bool
	}{
		{"indentation", []string{head + tail}, true},
		{"gap", []string{head + "13| setup(t)\n14| return t.filter"}, false},
		{"different-file", []string{head + "File: other.go\n" + tail}, false},
		{"different-revision", []string{"SIDE: old\n" + head, tail}, false},
		{"intervening-line", []string{head + "12| t = newTemplate()\n13| setup(t)\n14| return t.filter"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := verificationRound{}
			for _, data := range tc.results {
				v.observe(data)
			}
			if got := groundedClaim("scope.go", "+t.filter += scope", witness, []model.Diff{{NewPath: "scope.go", Diff: "@@ -1 +1 @@\n-t.filter = scope\n+t.filter += scope"}}, v.sources); got != tc.ok {
				t.Fatalf("got %t for %v", got, v.sources)
			}
		})
	}
}

func TestVerificationCallerInAnotherDiff(t *testing.T) {
	files := []model.Diff{
		{NewPath: "limit.go", Diff: "@@ -1 +1 @@\n-return n <= 10\n+return n < 10"},
		{NewPath: "client.go", Diff: "@@ -1 +1 @@\n-Accept(9)\n+Accept(10)"},
	}
	if !groundedClaim("limit.go", "+return n < 10", "Accept(10)", files, nil) ||
		groundedClaim("client.go", "+return n < 10", "Accept(10)", files, nil) {
		t.Fatal("a caller may be in another file, the changed line must belong to the finding")
	}
}

func TestVerificationSettledQuestionPlaceholder(t *testing.T) {
	const open = `{"id":"c-0","decision":"unresolved","reason":"Unknown.","question":"Which caller?","change":"","witness":""}`
	const settled = `{"id":"c-1","decision":"disproven","reason":"Already guarded.","question":"","change":"","witness":""}`
	parse := func(row string) []verificationDecision {
		return parseVerification(`{"decisions":[`+open+","+row+`]}`, make([]model.LlmComment, 2), nil, nil)
	}
	rows := parse(settled)
	if len(rows) != 2 || rows[0].Reason != "Which caller?" || rows[1].Decision != "disproven" || rows[1].Reason != "Already guarded." {
		t.Fatal(rows)
	}
	if got := parse(strings.Replace(settled, "disproven", "verified", 1)); len(got) != 2 || got[1].Decision != "unresolved" {
		t.Fatal(got)
	}
	for _, bad := range []string{
		strings.Replace(settled, "Already guarded.", "", 1),
		strings.Replace(settled, `"question":""`, `"question":"Why?"`, 1),
		strings.Replace(settled, `"question":""`, `"question":null`, 1),
		strings.Replace(settled, `"question":""`, `"question":"","question":""`, 1),
	} {
		if parse(bad) != nil {
			t.Fatal(bad)
		}
	}
}

func TestVerificationSeparateQuestion(t *testing.T) {
	const settled = `{"id":"c-0","decision":"disproven","reason":"Fresh instance."}`
	const open = `{"id":"c-1","decision":"unresolved","reason":"Consumer unavailable.","question":"Who owns this contract?"}`
	parse := func(row string) []verificationDecision {
		return parseVerification(`{"decisions":[`+settled+","+row+`]}`, make([]model.LlmComment, 2), nil, nil)
	}
	got := parse(open)
	if len(got) != 2 || got[0].Decision != "disproven" || got[1].Reason != "Who owns this contract?" {
		t.Fatal(got)
	}
	for _, variant := range []string{
		strings.Replace(open, `"reason":"Consumer unavailable.",`, "", 1),
		strings.Replace(open, "Consumer unavailable.", "Who owns this contract?", 1),
	} {
		if result := parse(variant); len(result) != 2 || result[1].Decision != "unresolved" || result[1].Reason != "Who owns this contract?" {
			t.Fatal(result)
		}
	}
	for _, bad := range []string{
		strings.Replace(open, "unresolved", "verified", 1),
		strings.Replace(open, "unresolved", "disproven", 1),
		strings.Replace(open, `"question":`, `"question":"duplicate","question":`, 1),
		strings.Replace(open, `"question":`, `"unknown":`, 1),
		strings.Replace(open, `"Who owns this contract?"`, "null", 1),
		strings.Replace(open, `"Who owns this contract?"`, "42", 1),
		strings.Replace(open, "Who owns this contract?", " ", 1),
		strings.Replace(open, "Consumer unavailable.", " ", 1),
	} {
		if parse(bad) != nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestVerificationNullCitationsNeverAuthorizePublication(t *testing.T) {
	for _, tc := range []struct{ decision, want string }{{"verified", "unresolved"}, {"unresolved", "unresolved"}, {"disproven", "disproven"}} {
		raw := fmt.Sprintf(`{"decisions":[{"id":"c-0","decision":"%s","reason":"Check trigger","witness":null,"change":null}]}`, tc.decision)
		rows := parseVerification(raw, []model.LlmComment{{Path: "x"}}, nil, nil)
		if len(rows) != 1 || rows[0].Decision != tc.want {
			t.Fatalf("%s: %+v", tc.decision, rows)
		}
		for _, bad := range []string{strings.Replace(raw, `"Check trigger"`, "null", 1), strings.Replace(raw, `"witness":null`, `"witness":[]`, 1), strings.Replace(raw, `"change":null`, `"change":null,"change":"+line"`, 1)} {
			if parseVerification(bad, []model.LlmComment{{Path: "x"}}, nil, nil) != nil {
				t.Fatal(bad)
			}
		}
	}
}

func TestVerificationNamedCallEvidence(t *testing.T) {
	const change = "+bucket = width_bucket(value, thresholds)"
	const claim = "width_bucket(value, thresholds) returns zero before the first threshold, so blindly subtracting one can underflow."
	for _, tc := range []struct{ witness, want string }{
		{"thresholds = [10,20]", "unresolved"},
		{"legacy_width_bucket(1, thresholds)", "unresolved"},
		{"bucket = width_bucket(value, thresholds)\nthresholds = [10,20]", "unresolved"},
		{"assert WIDTH_BUCKET(1, thresholds) == 0", "verified"},
	} {
		raw := fmt.Sprintf(`{"decisions":[{"id":"c-0","decision":"verified","reason":"Check lower boundary","change":%q,"witness":%q}]}`, change, tc.witness)
		rows := parseVerification(raw, []model.LlmComment{{Path: "x", Content: claim}}, []model.Diff{{NewPath: "x", Diff: "@@ -1 +1 @@\n" + change}}, []string{tc.witness})
		if len(rows) != 1 || rows[0].Decision != tc.want {
			t.Errorf("witness %q: %+v", tc.witness, rows)
		}
	}
}

func TestVerificationRustMoveRequiresTypeEvidence(t *testing.T) {
	const change = "+    value: *input.value,"
	const claim = "Moving out of a shared reference raises E0507 because Token is not Copy."
	for _, tc := range []struct{ claim, witness, want string }{
		{claim, "value: &'a dep::Token", "unresolved"},
		{"Token does not implement `Copy`; moving out fails.", "value: &Token", "unresolved"},
		{"This moves a non-Copy Token from a borrow.", "value: &Token", "unresolved"},
		{claim, "#[derive(Clone, Copy)]\nstruct Token(String);", "unresolved"},
		{claim, "struct Other(String);", "unresolved"},
		{claim, "struct Token(String);", "verified"},
		{claim, "impl Drop for Token {", "verified"},
		{claim, "struct Token(i32);", "unresolved"},
		{claim, "// struct Token(String);", "unresolved"},
		{claim, "struct Token(i32); struct Other(String);", "unresolved"},
		{"The copied value bypasses the input guard.", "value: &Token", "verified"},
	} {
		raw := fmt.Sprintf(`{"decisions":[{"id":"c-0","decision":"verified","reason":"Inspect borrow","change":%q,"witness":%q}]}`, change, tc.witness)
		rows := parseVerification(raw, []model.LlmComment{{Path: "x.rs", Content: tc.claim}}, []model.Diff{{NewPath: "x.rs", Diff: "@@ -1 +1 @@\n" + change}}, []string{tc.witness})
		if len(rows) != 1 || rows[0].Decision != tc.want {
			t.Errorf("%q %q: %+v", tc.claim, tc.witness, rows)
		}
	}
}

func TestVerificationChecksProposedRepair(t *testing.T) {
	const verdict = `{"decisions":[{"id":"c-0","decision":"verified","change":"+await release();","witness":"await release(id);","reason":"release can fail"}]}`
	files := []model.Diff{{NewPath: "worker.mjs", Diff: "@@ -1 +1 @@\n+await release();"}}
	for _, tc := range []struct{ patch, want string }{
		{"await release().catch(() => {});", "unresolved"},
		{"await release().catch( async err => {  });", "unresolved"},
		{"try { await release() } catch (err) {}", "unresolved"},
		{"await release().catch(err => { throw err });", "verified"},
		{"await release().catch(recordFailure);", "verified"},
		{"", "verified"},
	} {
		comments := []model.LlmComment{{Path: "worker.mjs", SuggestionCode: tc.patch}}
		if tc.patch != "" && !strings.Contains(buildGroupFilterCommentsJSON(comments), `"suggestion_code"`) {
			t.Fatal("repair missing from verification input")
		}
		got := parseVerification(verdict, comments, files, []string{"await release(id);"})
		if len(got) != 1 || got[0].Decision != tc.want {
			t.Errorf("%q: %+v", tc.patch, got)
		}
	}
}

func TestVerificationMissingChangesCorrection(t *testing.T) {
	raw := `{"decisions":[{"id":"c-0","decision":"verified","reason":"wrong multiplier","witness":"milliseconds"},{"id":"c-1","decision":"verified","reason":"exclusive endpoint","witness":"inclusive"}]}`
	parse := func(s string) []verificationDecision {
		return parseVerification(s, make([]model.LlmComment, 2), nil, nil)
	}
	if !missingBatchCitations(parse(raw)) {
		t.Fatal("uncited batch must request correction")
	}
	for _, v := range []string{`"decision":"unresolved"`, `"decision":"disproven"`, `"decision":"verified","change":"+x"`} {
		rows := parse(strings.Replace(raw, `"decision":"verified"`, v, 1))
		if len(rows) != 2 || missingBatchCitations(rows) || rows[1].Decision != "unresolved" {
			t.Fatalf("must preserve mixed decisions %+v", rows)
		}
	}
}
