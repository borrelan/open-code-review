// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/alibaba/open-code-review/internal/evidence"
	"github.com/alibaba/open-code-review/internal/pathutil"
)

const stderrLimit = 8 << 10
const controlTimeout = 15 * time.Second
const defaultQLTYConfig = "config_version = \"0\"\n"
const sandboxSetup = `set -u
umask 077
report=$1
shift
cp -R /source/. /workspace/ || exit 125
`

var sourceSandbox = sandboxSetup + `cd /out || exit 125
printf '{}\n' >clone.json || exit 125
cat >source.yml <<'RULES' || exit 125
` + sourceRules() + `RULES
` + runCheck

const sandboxWrapper = sandboxSetup + `cd /workspace || exit 125
export PATH=/workspace/node_modules/.bin:$PATH
if [ "$1" = qlty ]; then
 git -c core.hooksPath=/dev/null -c init.defaultBranch=main init --quiet --template= . || exit 125
 if [ ! -f .qlty/qlty.toml ]; then
  if [ -f .qlty.toml ]; then exit 125; fi
  mkdir -p .qlty || exit 125
  printf '%s\n' 'config_version = "0"' >.qlty/qlty.toml || exit 125
 fi
fi
` + runCheck

const runCheck = `version_status=1
case "$1" in
 /usr/local/bin/jscpd|/usr/local/bin/semgrep|jscpd|qlty|eslint|knip|depcruise|tsc|vue-tsc|oxlint|ruff|semgrep|npm|pnpm|yarn|bun|cargo|python3)
  "$1" --version >/out/version.stdout 2>/out/version.stderr
  version_status=$?
  ;;
 go)
  "$1" version >/out/version.stdout 2>/out/version.stderr
  version_status=$?
  ;;
esac
printf 'OCR_LOCALCHECK_VERSION=' >&2
if [ "$version_status" = 0 ]; then
 head -c 128 /out/version.stdout | tr '\r\n\t' '   ' >&2
fi
printf '\n' >&2
"$@" >/out/command.stdout 2>/out/command.stderr
status=$?
head -c 8192 /out/command.stderr >&2
if [ -n "$report" ]; then
 payload=/out/$report
else
 payload=/out/command.stdout
fi
if [ ! -f "$payload" ] || [ -L "$payload" ]; then
 exit 125
fi
head -c 8388609 "$payload"
exit "$status"
`

func (spec CheckSpec) memoryMiB() int {
	// The fixed clone detector indexes the entire tree in a single process.
	if !spec.projectCommand && spec.Tool == "jscpd" {
		return 2048
	}
	return 512
}

func (spec CheckSpec) sandbox() string {
	if spec.projectCommand {
		return sandboxWrapper
	}
	return sourceSandbox
}

type dockerControl struct{ binary, home, image string }
type execution struct {
	Raw                []byte
	Stderr             string
	Version            string
	ExitCode           int
	TimedOut, Overflow bool
}

type cappedBuffer struct {
	mu       sync.Mutex
	data     bytes.Buffer
	limit    int
	overflow bool
	cancel   context.CancelFunc
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	remaining := b.limit - b.data.Len()
	if remaining > 0 {
		_, _ = b.data.Write(p[:min(len(p), remaining)])
	}
	if len(p) > remaining {
		b.overflow = true
		if b.cancel != nil {
			b.cancel()
		}
	}
	return n, nil
}

func externalBinary(repo, name string) (string, error) {
	repository, err := pathutil.CanonicalPath(repo)
	if err != nil {
		return "", err
	}
	binary, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%s is required for local checks", name)
	}
	parent, err := pathutil.CanonicalPath(filepath.Dir(binary))
	if err != nil {
		return "", err
	}
	selected := filepath.Join(parent, filepath.Base(binary))
	if pathutil.WithinBase(repository, selected) {
		return "", fmt.Errorf("repository-local %s executables are forbidden", name)
	}
	target, err := pathutil.CanonicalPath(selected)
	if err != nil {
		return "", err
	}
	if pathutil.WithinBase(repository, target) {
		return "", fmt.Errorf("repository-local %s executable targets are forbidden", name)
	}
	return target, nil
}

func (d *dockerControl) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, d.binary, args...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + d.home, "DOCKER_CONFIG=" + d.home, "LC_ALL=C"}
	cmd.Dir = d.home
	cmd.WaitDelay = time.Second
	return cmd
}

func (d *dockerControl) control(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, controlTimeout)
	defer cancel()
	out := &cappedBuffer{limit: 64 << 10, cancel: cancel}
	stderr := &cappedBuffer{limit: stderrLimit}
	cmd := d.command(ctx, args...)
	cmd.Stdout = out
	cmd.Stderr = stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		err = errors.Join(err, ctx.Err())
	}
	if out.overflow {
		err = errors.Join(err, errors.New("Docker control output exceeded its limit"))
	}
	if err != nil {
		return nil, fmt.Errorf("Docker %s failed: %w", args[0], err)
	}
	return out.data.Bytes(), nil
}

func newDocker(ctx context.Context, repo, image, home string) (*dockerControl, error) {
	if image == "" || len(image) > 256 || strings.ContainsAny(image, "\x00\r\n") || strings.HasPrefix(image, "-") {
		return nil, errors.New("an existing local check image is required")
	}
	binary, err := externalBinary(repo, "docker")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(home, 0700); err != nil {
		return nil, err
	}
	d := &dockerControl{binary: binary, home: home}
	raw, err := d.control(ctx, "image", "inspect", "--format", "{{.Id}}", "--", image)
	if err != nil {
		return nil, fmt.Errorf("inspect existing local image (no pull permitted): %w", err)
	}
	id := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(id, "sha256:") || len(id) != 71 || !lowerHex(id[7:], 64) {
		return nil, errors.New("Docker image inspection did not return an immutable sha256 ID")
	}
	d.image = id
	return d, nil
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (d *dockerControl) recoverCreate(name, label string) error {
	ctx, cancel := context.WithTimeout(context.Background(), controlTimeout)
	defer cancel()
	raw, err := d.control(ctx, "container", "ls", "--all", "--no-trunc", "--filter", "name=^/"+name+"$", "--filter", "label=org.opencodereview.localcheck="+label, "--format", "{{.ID}}")
	if err != nil {
		return fmt.Errorf("cannot prove failed-create cleanup: %w", err)
	}
	for _, id := range strings.Fields(string(raw)) {
		if !lowerHex(id, 64) {
			return errors.New("invalid container ID during failed-create recovery")
		}
		if _, err := d.control(ctx, "rm", "--force", "--volumes", id); err != nil {
			return err
		}
	}
	return nil
}

func (d *dockerControl) run(parent context.Context, source string, spec CheckSpec) (result execution, retErr error) {
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return result, err
	}
	label := hex.EncodeToString(token)
	name := "ocr-localcheck-" + label
	if strings.ContainsAny(source, ",\r\n") {
		return result, errors.New("unsupported source mount path")
	}
	memory := fmt.Sprintf("%dm", spec.memoryMiB())
	args := []string{"create", "--pull", "never", "--name", name, "--label", "org.opencodereview.localcheck=" + label,
		"--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", "65534:65534", "--pids-limit", "128", "--memory", memory, "--memory-swap", memory, "--cpus", "2",
		"--mount", "type=bind,src=" + source + ",dst=/source,readonly",
		"--tmpfs", "/workspace:rw,nosuid,nodev,size=192m,mode=1777", "--tmpfs", "/home/check:rw,nosuid,nodev,size=16m,mode=1777",
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777", "--tmpfs", "/out:rw,nosuid,nodev,size=128m,mode=1777",
		"--env", "HOME=/home/check", "--env", "TMPDIR=/tmp", "--env", "LC_ALL=C", "--env", "CI=1",
		"--env", "GIT_CONFIG_NOSYSTEM=1", "--env", "GIT_CONFIG_GLOBAL=/dev/null", "--env", "GIT_TERMINAL_PROMPT=0",
		"--env", "PATH=/usr/local/bin:/usr/bin:/bin", "--workdir", "/workspace",
		"--entrypoint", "/bin/sh", d.image, "-c", spec.sandbox(), "ocr-localcheck", spec.Report}
	args = append(args, spec.Command...)
	created, err := d.control(parent, args...)
	if err != nil {
		return result, errors.Join(err, d.recoverCreate(name, label))
	}
	id := strings.TrimSpace(string(created))
	if !lowerHex(id, 64) {
		return result, errors.Join(errors.New("invalid created Docker container ID"), d.recoverCreate(name, label))
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), controlTimeout)
		defer cancel()
		_, err := d.control(ctx, "rm", "--force", "--volumes", id)
		retErr = errors.Join(retErr, err)
	}()
	ctx, stop := context.WithTimeout(parent, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer stop()
	captureCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &cappedBuffer{limit: evidence.MaxBytes, cancel: cancel}
	stderr := &cappedBuffer{limit: stderrLimit}
	cmd := d.command(captureCtx, "start", "--attach", id)
	cmd.Stdout = out
	cmd.Stderr = stderr
	startErr := cmd.Run()
	result.Raw = append([]byte(nil), out.data.Bytes()...)
	result.Stderr = stderr.data.String()
	result.Version, result.Stderr = parseVersionHeader(result.Stderr)
	result.Overflow = out.overflow
	result.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	if parent.Err() != nil {
		return result, parent.Err()
	}
	if result.TimedOut || result.Overflow {
		result.ExitCode = 125
		return result, nil
	}
	stateRaw, err := d.control(parent, "container", "inspect", "--format", "{{json .State}}", id)
	if err != nil {
		return result, err
	}
	var state struct {
		ExitCode int
		Running  bool
		Error    string
	}
	if err := json.Unmarshal(stateRaw, &state); err != nil {
		return result, fmt.Errorf("decode Docker execution state: %w", err)
	}
	if state.Running || state.Error != "" {
		return result, errors.New("Docker did not establish a completed check execution")
	}
	result.ExitCode = state.ExitCode
	if startErr != nil {
		var exit *exec.ExitError
		if !errors.As(startErr, &exit) || state.ExitCode == 0 {
			return result, errors.New("Docker attach failed independently of check execution")
		}
	}
	return result, nil
}
