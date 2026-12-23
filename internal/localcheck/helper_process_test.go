// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

const localcheckFixtureMagic = "ocr-localcheck-process-fixture-v1"
const localcheckFixtureSuffix = ".localcheck-fixture.json"

type localcheckProcessFixture struct {
	Magic  string `json:"magic"`
	Kind   string `json:"kind"`
	Mode   string `json:"mode"`
	Marker string `json:"marker,omitempty"`
}

func fixtureExecutable(t *testing.T, directory, name string, config localcheckProcessFixture) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	destination := filepath.Join(directory, name)
	source, err := os.Open(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(target, source)
	if err := errors.Join(copyErr, target.Close()); err != nil {
		t.Fatal(err)
	}
	config.Magic = localcheckFixtureMagic
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination+localcheckFixtureSuffix, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return destination
}

func init() {
	executable, err := os.Executable()
	if err != nil {
		return
	}
	name := strings.ToLower(filepath.Base(executable))
	if name != "docker" && name != "docker.exe" && name != "git" && name != "git.exe" {
		return
	}
	raw, err := os.ReadFile(executable + localcheckFixtureSuffix)
	if os.IsNotExist(err) {
		return
	}
	if err != nil || len(raw) > 4096 {
		syscall.Exit(96)
	}
	var config localcheckProcessFixture
	if json.Unmarshal(raw, &config) != nil || config.Magic != localcheckFixtureMagic {
		syscall.Exit(96)
	}
	code := 99
	switch config.Kind {
	case "docker":
		code = runDockerFixture(filepath.Dir(executable), config.Mode, os.Args[1:])
	case "marker":
		if err := os.WriteFile(config.Marker, []byte("executed"), 0600); err != nil {
			code = 98
		}
	case "exit99":
	default:
		code = 97
	}
	// These synchronous fake CLIs must retain the existing one-second check
	// deadline; bypass the race runtime's one-second shutdown sleep in helpers.
	// The parent test process still runs Collect under the race detector.
	syscall.Exit(code)
}

type dockerFixtureState struct {
	Content string `json:"content"`
	Source  string `json:"source"`
}

func runDockerFixture(root, mode string, args []string) int {
	environment := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		environment[key] = value
	}
	log, err := os.OpenFile(filepath.Join(root, "calls.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return 96
	}
	record := struct {
		Args []string          `json:"args"`
		Env  map[string]string `json:"env"`
	}{args, environment}
	if err := errors.Join(json.NewEncoder(log).Encode(record), log.Close()); err != nil {
		return 96
	}
	statePath := filepath.Join(root, "state.json")
	readState := func() (dockerFixtureState, error) {
		var state dockerFixtureState
		raw, err := os.ReadFile(statePath)
		if err != nil {
			return state, err
		}
		err = json.Unmarshal(raw, &state)
		return state, err
	}
	image := "sha256:" + strings.Repeat("a", 64)
	cid := strings.Repeat("b", 64)
	pair := func(a, b string) bool { return len(args) >= 2 && args[0] == a && args[1] == b }
	switch {
	case pair("image", "inspect"):
		if mode == "missing-image" {
			return 1
		}
		fmt.Fprintln(os.Stdout, image)
		return 0
	case len(args) > 0 && args[0] == "create":
		source := ""
		for _, arg := range args {
			if strings.HasPrefix(arg, "type=bind,") {
				_, source, _ = strings.Cut(arg, "src=")
				source, _, _ = strings.Cut(source, ",")
				break
			}
		}
		if source == "" {
			return 95
		}
		content, err := os.ReadFile(filepath.Join(source, "example.go"))
		if err != nil {
			return 96
		}
		raw, err := json.Marshal(dockerFixtureState{string(content), source})
		if err != nil {
			return 96
		}
		if err := os.WriteFile(statePath, raw, 0600); err != nil {
			return 96
		}
		fmt.Fprintln(os.Stdout, cid)
		if mode == "create-error" {
			return 1
		}
		return 0
	case pair("container", "ls"):
		fmt.Fprintln(os.Stdout, cid)
		return 0
	case pair("start", "--attach"):
		switch mode {
		case "tsc":
			fmt.Fprint(os.Stderr, "OCR_LOCALCHECK_VERSION=Version 5.9.3\n")
		case "versionfallback":
			fmt.Fprint(os.Stderr, "OCR_LOCALCHECK_VERSION=\x1b[31mfixture-lint 9.1\x1b[0m\n")
		default:
			fmt.Fprint(os.Stderr, "OCR_LOCALCHECK_VERSION=\n")
		}
		switch mode {
		case "tsc":
			fmt.Fprint(os.Stdout, "/workspace/example.ts(2,1): error TS2322: Type string is not assignable to type number.\nUNLOCATED_TS_OUTPUT\n")
			fmt.Fprint(os.Stderr, "UNLOCATED_TS_STDERR\n")
			return 0
		case "diagnostic":
			fmt.Fprint(os.Stdout, "\x1b[31mcompiler failure\x1b[0m\x00"+strings.Repeat(" detail ", 4000))
			fmt.Fprint(os.Stderr, "\x1b[32mstderr diagnostic\x1b[0m\x07")
			return 0
		case "timeout":
			time.Sleep(10 * time.Second)
		case "overflow":
			fmt.Fprint(os.Stdout, strings.Repeat("x", 8*1024*1024+1))
			return 0
		}
		state, err := readState()
		if err != nil {
			return 96
		}
		line := 2
		if strings.HasPrefix(state.Content, "// inserted") {
			line = 3
		}
		driver := map[string]any{"name": "fixture-lint", "version": "1"}
		if mode == "versionfallback" {
			delete(driver, "version")
		}
		path := "example.go"
		if mode == "absolute" {
			path = "/workspace/example.go"
		}
		results := []any{map[string]any{"ruleId": "R1", "message": map[string]any{"text": "Finding"}, "locations": []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": path}, "region": map[string]any{"startLine": line}}}}}}
		if mode == "base-failed-empty" {
			results = []any{}
		}
		report := map[string]any{"version": "2.1.0", "runs": []any{map[string]any{"tool": map[string]any{"driver": driver}, "results": results}}}
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			return 96
		}
		return 0
	case pair("container", "inspect"):
		if mode == "inspect-error" {
			return 1
		}
		state, err := readState()
		if err != nil {
			return 96
		}
		code := 0
		if mode == "failed" || mode == "tsc" || mode == "base-failed-empty" && !strings.HasPrefix(state.Content, "// inserted") {
			code = 2
		}
		result := struct {
			ExitCode int
			Running  bool
			Error    string
		}{ExitCode: code}
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			return 96
		}
		return 0
	case pair("rm", "--force"):
		return 0
	default:
		return 9
	}
}
