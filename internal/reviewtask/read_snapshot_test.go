// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package reviewtask

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/tool"
)

type readSnapshotWire struct {
	Reads []struct {
		Tool   string         `json:"tool"`
		Args   map[string]any `json:"args"`
		Result string         `json:"result"`
	} `json:"reads"`
	Omitted int `json:"omitted"`
}

func TestReadSnapshotProviderOwnedValidity(t *testing.T) {
	directory := t.TempDir()
	git := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = directory
		cmd.Stdin = strings.NewReader(input)
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, raw)
		}
		return strings.TrimSpace(string(raw))
	}
	git("", "init", "--bare", "--template=", ".")
	blob := git("Error: source data\n", "hash-object", "-w", "--stdin")
	tree := git("100644 blob "+blob+"\tError:report.go\x00", "mktree", "-z")
	find := tool.NewFileFind(&tool.FileReader{RepoDir: directory, Mode: tool.ModeCommit, Ref: tree})
	registry := tool.NewRegistry()
	registry.Register(find)
	diffs := tool.NewFileReadDiff(tool.NewDiffMap(map[string]string{"ok.go": "Error: source data\n"}))
	diffs.Omitted = model.SnapshotOmissions{"denied.go": true}
	registry.Register(diffs)
	reads := NewReadSnapshot(4096)
	runner := NewRunner(Deps{Tools: registry})
	ctx := context.WithValue(t.Context(), readSnapshotKey{}, reads)
	output := snapshotCall(runner, ctx, "file_find", `{"query_name":"report.go"}`)
	if output != "Error:report.go" {
		t.Fatalf("native filename result=%q", output)
	}
	if got := snapshotWire(t, reads.Context(4096)); len(got.Reads) != 1 || got.Reads[0].Result != output {
		t.Fatalf("successful Error: filename lost: %+v", got)
	}
	good := snapshotCall(runner, ctx, "file_read_diff", `{"path_array":["ok.go"]}`)
	if got := snapshotWire(t, reads.Context(4096)); len(got.Reads) != 2 || got.Reads[1].Result != good {
		t.Fatal("source prose mistaken for provider error")
	}
	access, err := tool.NewComparisonCodeAccess(tool.FileReader{Mode: tool.ModeCommit, Ref: "-new"}, tool.FileReader{Mode: tool.ModeCommit, Ref: "-old"})
	if err != nil {
		t.Fatal(err)
	}
	search := tool.NewCodeSearch(&tool.FileReader{})
	search.Access = access
	for _, side := range []string{"new", "old"} {
		args := map[string]any{"search_text": "needle", "side": side}
		legacy, legacyErr := search.Execute(t.Context(), args)
		output, valid, err := tool.ExecuteObserved(t.Context(), search, args)
		want := "Error: ref must not start with '-'"
		if side == "old" {
			want = "SIDE: old\nREVISION: -old\n" + want
		}
		if legacyErr != nil || err != nil || valid || output != want || legacy != want {
			t.Fatalf("%s-side invalid ref changed: %q %v %v", side, output, valid, err)
		}
	}
	before := reads.Context(4096)
	for _, args := range []map[string]any{{"path_array": []any{"ok.go", "missing.go"}}, {"path_array": []any{"ok.go", "denied.go"}}} {
		legacy, legacyErr := diffs.Execute(t.Context(), args)
		observed, valid, err := tool.ExecuteObserved(t.Context(), diffs, args)
		if err != nil || legacyErr != nil || valid || observed != legacy || !strings.Contains(observed, "==== FILE: ok.go") {
			t.Fatalf("mixed result changed: %q %v %v", observed, valid, err)
		}
		encoded, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		snapshotCall(runner, ctx, "file_read_diff", string(encoded))
	}
	text, valid, err := tool.ExecuteObserved(t.Context(), find, map[string]any{})
	if err != nil || valid || text != "// The file was not found" {
		t.Fatalf("blank find changed: %q %v %v", text, valid, err)
	}
	snapshotCall(runner, ctx, "file_find", `{}`)
	if reads.Context(4096) != before {
		t.Fatal("invalid mixed/blank result captured")
	}
	diffs.SetDiffMap(tool.NewDiffMap(map[string]string{"large.go": strings.Repeat("x", 1<<20)}))
	small := NewReadSnapshot(100)
	ctx = context.WithValue(t.Context(), readSnapshotKey{}, small)
	snapshotCall(runner, ctx, "file_read_diff", `{"path_array":["large.go"]}`)
	if got := snapshotWire(t, small.Context(100)); len(got.Reads) != 0 || got.Omitted != 1 {
		t.Fatalf("large result retained: %+v", got)
	}
}

func snapshotWire(t *testing.T, text string) readSnapshotWire {
	t.Helper()
	var wire readSnapshotWire
	if err := json.Unmarshal([]byte(text), &wire); err != nil {
		t.Fatalf("invalid snapshot %q: %v", text, err)
	}
	return wire
}

func snapshotCall(r *Runner, ctx context.Context, name, args string) string {
	return r.executeToolCall(ctx, "group", llm.ToolCall{Function: llm.FunctionCall{Name: name, Arguments: args}}, nil, "").Data
}

func TestReadSnapshotRealProviderAndGroupLifetime(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "a.go"), []byte("package main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	client := &fakeClient{responses: []*llm.ChatResponse{fileReadToolCallResponse("read", `{"file_path":"a.go"}`), taskDoneResponse(), taskDoneResponse(), fileReadToolCallResponse("read", `{"file_path":"a.go"}`), taskDoneResponse()}}
	deps := newTestDeps(client)
	deps.Tools = tool.NewRegistry()
	deps.Tools.Register(tool.NewFileRead(&tool.FileReader{RepoDir: directory}))
	runner := NewRunner(deps)
	reads := NewReadSnapshot(4096)
	completed, stop, err := runner.RunMainTaskWithReads(t.Context(), []llm.Message{llm.NewTextMessage("user", "review")}, "a", reads)
	if err != nil || !completed || stop != llmloop.StopNone {
		t.Fatalf("run=%v %v %v", completed, stop, err)
	}
	wire := snapshotWire(t, reads.Context(4096))
	if len(wire.Reads) != 1 || wire.Reads[0].Tool != "file_read" || wire.Reads[0].Args["file_path"] != "a.go" || !strings.Contains(wire.Reads[0].Result, "package main") {
		t.Fatalf("lost real read: %+v", wire)
	}
	other := NewReadSnapshot(4096)
	if _, _, err := runner.RunMainTaskWithReads(t.Context(), nil, "b", other); err != nil {
		t.Fatal(err)
	}
	if other.Context(4096) != "" {
		t.Fatal("prior group leaked into new group")
	}
	before := reads.Context(4096)
	if _, _, err := runner.RunMainTaskWithReads(t.Context(), nil, "c", nil); err != nil {
		t.Fatal(err)
	}
	if reads.Context(4096) != before {
		t.Fatal("nil snapshot retained another group's read")
	}
}

func TestReadSnapshotErrorsFakesAndCancellation(t *testing.T) {
	directory := t.TempDir()
	registry := tool.NewRegistry()
	registry.Register(tool.NewFileRead(&tool.FileReader{RepoDir: directory}))
	registry.Register(tool.NewFileReadDiff(tool.NewDiffMap(map[string]string{"a.go": "+ok"})))
	registry.Register(tool.NewCodeSearch(&tool.FileReader{RepoDir: directory}))
	reads := NewReadSnapshot(4096)
	runner := NewRunner(Deps{Tools: registry})
	ctx := context.WithValue(t.Context(), readSnapshotKey{}, reads)
	for _, item := range []struct{ name, args string }{
		{"file_read", `{`}, {"file_read", `{}`}, {"file_read", `{"file_path":"../outside"}`}, {"file_read", `{"file_path":".env"}`},
		{"file_read_diff", `{"path_array":["a.go","missing.go"]}`}, {"code_search", `{"search_text":""}`},
	} {
		snapshotCall(runner, ctx, item.name, item.args)
	}
	if reads.Context(4096) != "" {
		t.Fatal("invalid/denied/error text retained")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	snapshotCall(runner, canceled, "file_read_diff", `{"path_array":["a.go"]}`)
	if reads.Context(4096) != "" {
		t.Fatal("provider ignoring cancellation retained a result")
	}
	fakes := tool.NewRegistry()
	fakes.Register(&fakeFileReadProvider{result: "pretend success"})
	snapshotCall(NewRunner(Deps{Tools: fakes}), ctx, "file_read", `{"file_path":"a.go"}`)
	if reads.Context(4096) != "" {
		t.Fatal("fake/MCP-shaped provider retained")
	}
	if (*ReadSnapshot)(nil).Context(4096) != "" {
		t.Fatal("nil snapshot not empty")
	}
}

func TestReadSnapshotBoundedLatestCanonicalAndOverflow(t *testing.T) {
	registry := tool.NewRegistry()
	diffProvider := tool.NewFileReadDiff(tool.NewDiffMap(map[string]string{"a.go": "+\u65e5\u672c\u8a9e <&>\n", "b.go": strings.Repeat("+x\n", 80)}))
	registry.Register(diffProvider)
	runner := NewRunner(Deps{Tools: registry})
	reads := NewReadSnapshot(400)
	ctx := context.WithValue(t.Context(), readSnapshotKey{}, reads)
	first := snapshotCall(runner, ctx, "file_read_diff", `{"path_array":["a.go"],"extra":true}`)
	snapshotCall(runner, ctx, "file_read_diff", `{ "extra":true, "path_array": ["a.go"] }`)
	wire := snapshotWire(t, reads.Context(400))
	if len(wire.Reads) != 1 || wire.Omitted != 0 || wire.Reads[0].Result != first {
		t.Fatalf("canonical dedup/result fidelity: %+v", wire)
	}
	diffProvider.SetDiffMap(tool.NewDiffMap(map[string]string{"a.go": "+latest\n", "b.go": strings.Repeat("+x\n", 80)}))
	latest := snapshotCall(runner, ctx, "file_read_diff", `{"extra":true,"path_array":["a.go"]}`)
	if got := snapshotWire(t, reads.Context(400)); len(got.Reads) != 1 || got.Reads[0].Result != latest {
		t.Fatalf("latest observation lost: %+v", got)
	}
	snapshotCall(runner, ctx, "file_read_diff", `{"path_array":["b.go"]}`)
	wire = snapshotWire(t, reads.Context(400))
	if wire.Omitted == 0 {
		t.Fatal("overflow not disclosed")
	}
	for budget := 1; budget <= 450; budget++ {
		text := reads.Context(budget)
		if len(text) > budget || !utf8.ValidString(text) {
			t.Fatalf("invalid bound %d: %q", budget, text)
		}
		if text != "" {
			got := snapshotWire(t, text)
			if got.Omitted+len(got.Reads) != 2 {
				t.Fatalf("silent omissions: %+v", got)
			}
		}
	}
	tiny := NewReadSnapshot(1)
	ctx = context.WithValue(t.Context(), readSnapshotKey{}, tiny)
	snapshotCall(runner, ctx, "file_read_diff", `{"path_array":["a.go"]}`)
	if tiny.Context(1) != "" {
		t.Fatal("oversized envelope returned")
	}
	if got := snapshotWire(t, tiny.Context(100)); got.Omitted != 1 || len(got.Reads) != 0 {
		t.Fatalf("overflow count lost: %+v", got)
	}
}
