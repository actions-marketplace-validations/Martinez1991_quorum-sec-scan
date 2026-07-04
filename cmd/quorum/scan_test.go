package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quorum-sec/quorum/internal/adapter"
	"github.com/quorum-sec/quorum/internal/orchestrator"
	"github.com/quorum-sec/quorum/internal/report"
	"github.com/spf13/cobra"
)

// runScanArgs executes the scan command and returns its error. The remote
// guardrails are validated before any scanner runs, so these return early.
func runScanArgs(t *testing.T, args ...string) error {
	t.Helper()
	cmd := newRootCmd()
	cmd.SetArgs(append([]string{"scan"}, args...))
	return cmd.Execute()
}

func mustContain(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want error containing %q, got nil", sub)
	}
	if !strings.Contains(err.Error(), sub) {
		t.Fatalf("error %q does not contain %q", err.Error(), sub)
	}
}

func TestRemoteProviderGuardrails(t *testing.T) {
	// Invalid provider value.
	mustContain(t, runScanArgs(t, ".", "--advice-provider", "bogus"), "invalid --advice-provider")

	// Remote without egress consent → refused.
	t.Setenv("QUORUM_ADVICE_API_KEY", "")
	mustContain(t, runScanArgs(t, ".", "--advice", "--advice-provider", "remote"), "advice-allow-egress")

	// Remote under --offline → blocked regardless of consent.
	mustContain(t, runScanArgs(t, ".", "--advice", "--advice-provider", "remote", "--advice-allow-egress", "--offline"), "offline")

	// Consented but no API key → refused.
	mustContain(t, runScanArgs(t, ".", "--advice", "--advice-provider", "remote", "--advice-allow-egress"), "QUORUM_ADVICE_API_KEY")

	// Consented + key + --fix → refused (would upload source).
	t.Setenv("QUORUM_ADVICE_API_KEY", "sk-test")
	mustContain(t, runScanArgs(t, ".", "--advice", "--advice-provider", "remote", "--advice-allow-egress", "--fix", "suggest"), "--fix is not allowed")
}

func TestValidateTargetRef(t *testing.T) {
	for _, good := range []string{".", "./x", "myimage:1.2.3", "/work", "registry.io/app:tag"} {
		if err := validateTargetRef(good); err != nil {
			t.Errorf("validateTargetRef(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{"-rf", "--config=/etc/x", "-"} {
		if err := validateTargetRef(bad); err == nil {
			t.Errorf("validateTargetRef(%q) = nil, want error (argument injection)", bad)
		}
	}
}

func TestCheckTargetSize(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), make([]byte, 1024), 0o600); err != nil {
		t.Fatal(err)
	}

	// Under the (default) cap: ok.
	if err := checkTargetSize(adapter.TargetRepo, dir); err != nil {
		t.Fatalf("small dir should pass: %v", err)
	}
	// Tiny cap via env → exceeded.
	t.Setenv("QUORUM_MAX_TARGET_BYTES", "10")
	if err := checkTargetSize(adapter.TargetRepo, dir); err == nil {
		t.Error("expected size-cap error")
	}
	// Disabled (0) → ok even with a tiny would-be cap.
	t.Setenv("QUORUM_MAX_TARGET_BYTES", "0")
	if err := checkTargetSize(adapter.TargetRepo, dir); err != nil {
		t.Errorf("cap disabled should pass: %v", err)
	}
	// Image targets are skipped (no local tree).
	t.Setenv("QUORUM_MAX_TARGET_BYTES", "1")
	if err := checkTargetSize(adapter.TargetImage, "some-image:tag"); err != nil {
		t.Errorf("image target should be skipped: %v", err)
	}
}

func TestEmitCleansOutputPath(t *testing.T) {
	dir := t.TempDir()
	// A path with a ../ segment must be normalized before writing.
	out := filepath.Join(dir, "sub", "..", "report.json")
	want := filepath.Join(dir, "report.json")

	format, err := report.ParseFormat("json")
	if err != nil {
		t.Fatal(err)
	}
	if err := emit(&cobra.Command{}, &orchestrator.Result{}, format, out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("expected report at cleaned path %q: %v", want, err)
	}
}

func TestResolveCrosswalkDir(t *testing.T) {
	existing := t.TempDir()
	missing := filepath.Join(existing, "does-not-exist")

	t.Run("explicit flag is respected verbatim even if missing", func(t *testing.T) {
		if got := resolveCrosswalkDir(missing, true); got != missing {
			t.Fatalf("got %q, want %q", got, missing)
		}
	})

	t.Run("default dir used when it exists", func(t *testing.T) {
		if got := resolveCrosswalkDir(existing, false); got != existing {
			t.Fatalf("got %q, want %q", got, existing)
		}
	})

	t.Run("falls back to bundled dir when default missing", func(t *testing.T) {
		// Only meaningful where the bundled dir actually exists (the Docker image).
		if !isDir(bundledCrosswalkDir) {
			t.Skipf("%s not present in this environment", bundledCrosswalkDir)
		}
		if got := resolveCrosswalkDir(missing, false); got != bundledCrosswalkDir {
			t.Fatalf("got %q, want %q", got, bundledCrosswalkDir)
		}
	})

	t.Run("returns original when neither default nor bundle exist", func(t *testing.T) {
		if isDir(bundledCrosswalkDir) {
			t.Skip("bundled dir present; fallback would trigger")
		}
		if got := resolveCrosswalkDir(missing, false); got != missing {
			t.Fatalf("got %q, want %q", got, missing)
		}
	})
}

func TestIsDir(t *testing.T) {
	dir := t.TempDir()
	if !isDir(dir) {
		t.Fatalf("expected %q to be a dir", dir)
	}
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if isDir(file) {
		t.Fatalf("expected %q (a file) not to be a dir", file)
	}
	if isDir(filepath.Join(dir, "nope")) {
		t.Fatalf("expected missing path not to be a dir")
	}
}
