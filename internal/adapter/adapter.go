// Package adapter wraps each external scanner CLI and translates its native
// output into canonical model.Finding values. Adding a scanner = adding an
// adapter here; nothing in the core changes.
package adapter

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/quorum-sec/quorum/internal/model"
)

// defaultMaxOutputBytes caps how much stdout we buffer from a scanner. A
// malicious target/scanner (or a zip/xml bomb) could otherwise stream gigabytes
// and OOM the process. 512 MiB is far above any real report; override with
// QUORUM_MAX_OUTPUT_BYTES (bytes).
const defaultMaxOutputBytes = 512 << 20

func maxOutputBytes() int {
	if v := strings.TrimSpace(os.Getenv("QUORUM_MAX_OUTPUT_BYTES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return defaultMaxOutputBytes
}

// capWriter buffers up to max bytes and then quietly discards the rest, setting
// `over`. It keeps returning len(p) so the child process's pipe never blocks or
// errors — we detect truncation after the run and fail cleanly.
type capWriter struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if !w.over {
		if room := w.max - w.buf.Len(); room > 0 {
			if len(p) <= room {
				return w.buf.Write(p)
			}
			_, _ = w.buf.Write(p[:room])
		}
		w.over = true
	}
	return len(p), nil
}

// secretTokenRe matches long, secret-looking tokens (keys, base64/hex blobs).
// Short words fall through so the surrounding context stays readable.
var secretTokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{12,}`)

// redactSecretText masks secret-looking tokens in a snippet so a secret finding
// can carry locating context (the matched line) without leaking the value
// itself. Only the first 4 characters of each long token survive.
func redactSecretText(s string) string {
	return secretTokenRe.ReplaceAllStringFunc(s, func(tok string) string {
		return tok[:4] + "…REDACTED…"
	})
}

// TargetType enumerates what kind of artifact is being scanned.
type TargetType string

const (
	TargetImage TargetType = "image" // container image ref
	TargetRepo  TargetType = "repo"  // filesystem path (repo / IaC / manifests)
	TargetK8s   TargetType = "k8s"   // k8s manifests path or live cluster
)

// Target is the thing being scanned.
type Target struct {
	Type TargetType
	Ref  string // image reference or filesystem path
}

// Capability advertises what a scanner produces and for which targets.
type Capability struct {
	Type    model.FindingType
	Targets []TargetType
}

// Adapter is the contract every scanner integration implements.
type Adapter interface {
	Name() string
	// Version returns the installed tool version, or an error if the binary
	// is missing/unrunnable (used to skip unavailable scanners).
	Version(ctx context.Context) (string, error)
	// Supports reports whether this adapter can scan the given target.
	Supports(target Target) bool
	// Capabilities describes the finding types/targets this adapter covers.
	Capabilities() []Capability
	// Run invokes the tool and translates its output into canonical findings.
	Run(ctx context.Context, target Target) ([]model.Finding, error)
}

// Registry holds the known adapters keyed by name.
var registry = map[string]Adapter{}

// Register makes an adapter discoverable by name. Called from each adapter's
// init(). Panics on duplicate name (programming error).
func Register(a Adapter) {
	name := a.Name()
	if _, dup := registry[name]; dup {
		panic("adapter: duplicate registration for " + name)
	}
	registry[name] = a
}

// Get returns an adapter by name.
func Get(name string) (Adapter, bool) {
	a, ok := registry[strings.ToLower(name)]
	return a, ok
}

// All returns every registered adapter.
func All() []Adapter {
	out := make([]Adapter, 0, len(registry))
	for _, a := range registry {
		out = append(out, a)
	}
	return out
}

// Names returns the registered adapter names.
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	return out
}

// runCmd executes bin with args, returning stdout. stderr is folded into the
// error so adapters can surface why a tool failed. A non-zero exit is only an
// error when stdout is empty — several scanners exit non-zero precisely
// because they found issues (that is a successful scan, not a failure).
func runCmd(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	max := maxOutputBytes()
	stdout := &capWriter{max: max}
	var stderr bytes.Buffer
	cmd.Stdout = stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if stdout.over {
		return nil, fmt.Errorf("%s: output exceeded %d bytes — aborting to avoid OOM (raise QUORUM_MAX_OUTPUT_BYTES to override)", bin, max)
	}
	if err != nil {
		if stdout.buf.Len() == 0 {
			return nil, fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		// Non-zero exit but produced output: treat as success (findings-found convention).
	}
	return stdout.buf.Bytes(), nil
}

// extraArgs returns operator-supplied extra CLI arguments for a scanner, parsed
// from the QUORUM_<NAME>_ARGS environment variable (e.g. QUORUM_CHECKOV_ARGS,
// QUORUM_TRIVY_ARGS, QUORUM_KUBE_SCORE_ARGS). This lets a pipeline widen coverage — extra frameworks or
// checks — or pass a platform API key (e.g. `checkov --bc-api-key <key>` to
// unlock Prisma Cloud/Bridgecrew policies) without changing the adapter.
//
// The value is operator-controlled (whoever runs the container/CLI), the same
// trust level as the flags themselves. Values are split shell-style: on
// whitespace, honoring single and double quotes (no escape or var expansion).
func extraArgs(name string) []string {
	raw := strings.TrimSpace(os.Getenv(argsEnvName(name)))
	if raw == "" {
		return nil
	}
	return splitArgs(raw)
}

// argsEnvName maps a scanner name to its passthrough env var. Hyphens are
// normalized to underscores because a POSIX env var name may not contain a
// hyphen: e.g. "kube-score" → QUORUM_KUBE_SCORE_ARGS (not the invalid
// QUORUM_KUBE-SCORE_ARGS, which no shell can set).
func argsEnvName(name string) string {
	return "QUORUM_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_ARGS"
}

// splitArgs splits a command-line-ish string into arguments on whitespace,
// respecting single and double quotes so a value may contain spaces.
func splitArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inArg := false
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inArg = true
		case r == '\'' || r == '"':
			quote = r
			inArg = true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteRune(r)
			inArg = true
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}

// toolVersion runs `bin <args...>` and returns the trimmed first line, used by
// adapters to implement Version() and to detect a missing binary.
func toolVersion(ctx context.Context, bin string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s not available: %w", bin, err)
	}
	line := strings.TrimSpace(string(out))
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	return strings.TrimSpace(line), nil
}
