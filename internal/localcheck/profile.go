// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
)

const DefaultProfilePath = ".opencodereview/checks.json"

type Profile struct {
	SchemaVersion int         `json:"schema_version"`
	ContextFiles  []string    `json:"context_files"`
	Checks        []CheckSpec `json:"checks"`
}

type CheckSpec struct {
	projectCommand   bool
	ID               string   `json:"id"`
	Tool             string   `json:"tool"`
	Category         string   `json:"category"`
	Format           string   `json:"format"`
	Report           string   `json:"report,omitempty"`
	Command          []string `json:"command"`
	ConfigFiles      []string `json:"config_files,omitempty"`
	SuccessExitCodes []int    `json:"success_exit_codes,omitempty"`
	TimeoutSeconds   int      `json:"timeout_seconds,omitempty"`
}

func parseProfile(raw []byte) (Profile, error) {
	var p Profile
	if len(raw) > maxDocumentBytes {
		return p, errors.New("check profile exceeds 64 KiB")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("decode check profile: %w", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return p, errors.New("trailing profile JSON")
	}
	if p.SchemaVersion != 1 || len(p.Checks) > 32 || len(p.ContextFiles) > 13 {
		return p, errors.New("unsupported or oversized check profile")
	}
	for _, path := range p.ContextFiles {
		if !safePath(path) {
			return p, errors.New("unsafe profile context path")
		}
	}
	seen := map[string]bool{}
	for i := range p.Checks {
		c := &p.Checks[i]
		if !identifier(c.ID) || seen[c.ID] || c.Tool == "" || len(c.Tool) > 128 || strings.IndexFunc(c.Tool, unicode.IsControl) >= 0 {
			return p, errors.New("invalid or duplicate check identity")
		}
		seen[c.ID] = true
		switch c.Category {
		case "contracts", "tests", "types", "smells", "duplication", "architecture", "unused", "security", "performance":
		default:
			return p, errors.New("invalid check category")
		}
		if !slices.Contains([]string{"sarif", "jscpd", "eslint", "dependency-cruiser", "knip", "status", "ruff", "cargo", "tsc"}, c.Format) {
			return p, errors.New("unsupported check report format")
		}
		if len(c.Command) == 0 || len(c.Command) > 64 || c.Command[0] == "" || strings.HasPrefix(c.Command[0], "-") {
			return p, errors.New("check command must be a finite argv array")
		}
		total := 0
		for _, arg := range c.Command {
			total += len(arg)
			if len(arg) > 4096 || strings.IndexByte(arg, 0) >= 0 {
				return p, errors.New("invalid command argument")
			}
		}
		if total > 16384 {
			return p, errors.New("command argv exceeds 16 KiB")
		}
		if c.Report != "" {
			c.Report = strings.TrimPrefix(c.Report, "/out/")
			if !safePath(c.Report) {
				return p, errors.New("report must be a safe relative path under /out")
			}
		}
		if len(c.ConfigFiles) > 32 {
			return p, errors.New("too many configuration inputs")
		}
		for _, path := range c.ConfigFiles {
			if !safePath(path) {
				return p, errors.New("unsafe tool configuration path")
			}
		}
		if c.TimeoutSeconds == 0 {
			c.TimeoutSeconds = 120
		}
		if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 600 {
			return p, errors.New("check timeout must be between 1 and 600 seconds")
		}
		if len(c.SuccessExitCodes) == 0 {
			c.SuccessExitCodes = []int{0}
		}
		if len(c.SuccessExitCodes) > 16 {
			return p, errors.New("too many success exit codes")
		}
		for _, code := range c.SuccessExitCodes {
			if code < 0 || code > 255 || code == 125 || code == 126 || code == 127 {
				return p, errors.New("invalid success exit code")
			}
		}
	}
	return p, nil
}

func identifier(s string) bool {
	if len(s) < 1 || len(s) > 80 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return s != "." && s != ".."
}

func discover(root string) (Profile, error) {
	p := Profile{SchemaVersion: 1}
	has := func(name string) bool {
		s, e := os.Stat(filepath.Join(root, filepath.FromSlash(name)))
		return e == nil && s.Mode().IsRegular()
	}
	add := func(id, tool, category, format, report string, args []string, configs ...string) {
		p.Checks = append(p.Checks, CheckSpec{ID: id, Tool: tool, Category: category, Format: format, Report: report, Command: args, ConfigFiles: configs, SuccessExitCodes: []int{0}, TimeoutSeconds: 120})
	}
	var pkg struct {
		PackageManager  string            `json:"packageManager"`
		Scripts         map[string]string `json:"scripts"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	native := false
	manager := "npm"
	if has("package.json") {
		raw, err := readDiscoveryDocument(filepath.Join(root, "package.json"), "package manifest")
		if err != nil {
			return p, err
		}
		if err := json.Unmarshal(raw, &pkg); err != nil {
			return p, fmt.Errorf("read project scripts: %w", err)
		}
		manager, _, _ = strings.Cut(pkg.PackageManager, "@")
		if manager == "" {
			manager = "npm"
		}
		if !slices.Contains([]string{"npm", "pnpm", "yarn", "bun"}, manager) {
			return p, errors.New("unsupported project package manager")
		}
		configs := []string{"package.json"}
		for _, f := range []string{"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"} {
			if has(f) {
				configs = append(configs, f)
			}
		}
		if pkg.Scripts["check"] != "" {
			add("project-check", manager, "contracts", "status", "", []string{manager, "run", "check"}, configs...)
			native = true
		}
		dependency := func(name string) bool { return pkg.Dependencies[name] != "" || pkg.DevDependencies[name] != "" }
		if !native && dependency("eslint") {
			add("eslint", "eslint", "smells", "eslint", "", []string{"eslint", ".", "--format", "json"}, configs...)
			p.Checks[len(p.Checks)-1].SuccessExitCodes = []int{0, 1}
		}
		if !native {
			script := strings.TrimSpace(pkg.Scripts["typecheck"])
			direct := script == "tsc --noEmit" || script == "tsc --noEmit --pretty false" || script == "" && dependency("typescript") && has("tsconfig.json")
			if direct {
				cfg := slices.Clone(configs)
				if has("tsconfig.json") {
					cfg = append(cfg, "tsconfig.json")
				}
				add("typecheck", "tsc", "types", "tsc", "", []string{"tsc", "--noEmit", "--pretty", "false"}, cfg...)
			} else if script != "" {
				add("typecheck", manager, "types", "status", "", []string{manager, "run", "typecheck"}, configs...)
			}
		}
		if dependency("dependency-cruiser") {
			for _, f := range []string{".dependency-cruiser.cjs", ".dependency-cruiser.js", ".dependency-cruiser.json"} {
				if has(f) {
					add("dependency-cruiser", "dependency-cruiser", "architecture", "dependency-cruiser", "", []string{"depcruise", "--config", f, "--output-type", "json", "."}, append(slices.Clone(configs), f)...)
					p.Checks[len(p.Checks)-1].SuccessExitCodes = []int{0, 1}
					break
				}
			}
		}
		if dependency("knip") {
			cfg := slices.Clone(configs)
			for _, f := range []string{"knip.json", "knip.jsonc", "knip.ts"} {
				if has(f) {
					cfg = append(cfg, f)
				}
			}
			add("knip", "knip", "unused", "knip", "", []string{"knip", "--reporter", "json", "--no-progress"}, cfg...)
			p.Checks[len(p.Checks)-1].SuccessExitCodes = []int{0, 1}
		}
	}
	if has("Cargo.toml") {
		cfg := []string{"Cargo.toml"}
		if has("Cargo.lock") {
			cfg = append(cfg, "Cargo.lock")
		}
		add("cargo-clippy", "cargo", "smells", "cargo", "", []string{"cargo", "clippy", "--locked", "--all-targets", "--message-format=json"}, cfg...)
	}
	if has("go.mod") {
		cfg := []string{"go.mod"}
		if has("go.sum") {
			cfg = append(cfg, "go.sum")
		}
		add("go-vet", "go", "smells", "status", "", []string{"go", "vet", "./..."}, cfg...)
	}
	for _, f := range []string{"ruff.toml", ".ruff.toml", "pyproject.toml"} {
		if has(f) {
			raw, err := readDiscoveryDocument(filepath.Join(root, f), "tool configuration")
			if err != nil {
				return p, err
			}
			if f != "pyproject.toml" || bytes.Contains(raw, []byte("[tool.ruff")) {
				add("ruff", "ruff", "smells", "ruff", "", []string{"ruff", "check", ".", "--output-format", "json"}, f)
				p.Checks[len(p.Checks)-1].SuccessExitCodes = []int{0, 1}
				break
			}
		}
	}
	ownDuplicate := false
	scriptNames := make([]string, 0, len(pkg.Scripts))
	for script := range pkg.Scripts {
		scriptNames = append(scriptNames, script)
	}
	slices.Sort(scriptNames)
	for _, script := range scriptNames {
		if strings.Contains(strings.ToLower(script), "duplica") || strings.Contains(strings.ToLower(script), "jscpd") {
			ownDuplicate = true
			add("project-duplication", manager, "duplication", "status", "", []string{manager, "run", script}, "package.json")
			break
		}
	}
	if !ownDuplicate {
		add("jscpd", "jscpd", "duplication", "jscpd", "jscpd/jscpd-report.json", []string{"jscpd", ".", "--reporters", "json", "--output", "/out/jscpd"})
		p.Checks[len(p.Checks)-1].SuccessExitCodes = []int{0, 1}
	}
	{
		if has(".qlty/qlty.toml") || has(".qlty.toml") {
			cfg := ".qlty/qlty.toml"
			if has(".qlty.toml") {
				cfg = ".qlty.toml"
			}
			add("qlty-smells", "qlty", "smells", "sarif", "", []string{"qlty", "smells", "--all", "--sarif", "--quiet", "--no-duplication"}, cfg)
		} else {
			configured := false
			for _, f := range []string{".semgrep.yml", ".semgrep.yaml", "semgrep.yml", "semgrep.yaml"} {
				if has(f) {
					add("semgrep", "semgrep", "smells", "sarif", "", []string{"semgrep", "--config", f, "--sarif", "--metrics", "off", "--disable-version-check"}, f)
					p.Checks[len(p.Checks)-1].SuccessExitCodes = []int{0, 1}
					configured = true
					break
				}
			}
			if !configured {
				add("qlty-smells", "qlty", "smells", "sarif", "", []string{"qlty", "smells", "--all", "--sarif", "--include-tests", "--quiet", "--no-duplication"})
			}
		}
	}
	return p, nil
}

func readDiscoveryDocument(path, label string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("discovery input must be a regular file")
	}
	if info.Size() > maxDocumentBytes {
		return nil, fmt.Errorf("%s exceeds 64 KiB", label)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("discovery input must remain the same regular file")
	}
	if opened.Size() > maxDocumentBytes {
		return nil, fmt.Errorf("%s exceeds 64 KiB", label)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxDocumentBytes {
		return nil, fmt.Errorf("%s exceeds 64 KiB", label)
	}
	return raw, nil
}
