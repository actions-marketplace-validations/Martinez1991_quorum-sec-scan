package adapter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quorum-sec/quorum/internal/model"
)

func TestSplitArgs(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{"--framework terraform,secrets", []string{"--framework", "terraform,secrets"}},
		{"--bc-api-key abc123 --repo-id org/repo", []string{"--bc-api-key", "abc123", "--repo-id", "org/repo"}},
		{`--external-checks-dir "/path with space"`, []string{"--external-checks-dir", "/path with space"}},
		{"  a\t b   c ", []string{"a", "b", "c"}},
		{`--x 'single quoted'`, []string{"--x", "single quoted"}},
	}
	for _, c := range cases {
		got := splitArgs(c.in)
		if len(got) != len(c.want) {
			t.Errorf("splitArgs(%q) = %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("splitArgs(%q)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}

func TestCapWriter(t *testing.T) {
	w := &capWriter{max: 10}
	n, err := w.Write([]byte("hello")) // 5 bytes, under cap
	if err != nil || n != 5 {
		t.Fatalf("write1 n=%d err=%v", n, err)
	}
	if w.over {
		t.Fatal("should not be over after 5/10 bytes")
	}
	// Write past the cap: reports full length (pipe stays healthy) but truncates.
	n, err = w.Write([]byte("world!!!!!")) // would total 15 > 10
	if err != nil || n != 10 {
		t.Fatalf("write2 should report len(p)=10, got n=%d err=%v", n, err)
	}
	if !w.over {
		t.Fatal("expected over=true past the cap")
	}
	if w.buf.Len() != 10 {
		t.Fatalf("buffer should be capped at 10, got %d", w.buf.Len())
	}
	if got := w.buf.String(); got != "helloworld" {
		t.Fatalf("buffered = %q, want %q", got, "helloworld")
	}
}

func TestMaxOutputBytes(t *testing.T) {
	if maxOutputBytes() != defaultMaxOutputBytes {
		t.Errorf("default = %d, want %d", maxOutputBytes(), defaultMaxOutputBytes)
	}
	t.Setenv("QUORUM_MAX_OUTPUT_BYTES", "1024")
	if maxOutputBytes() != 1024 {
		t.Errorf("override = %d, want 1024", maxOutputBytes())
	}
	t.Setenv("QUORUM_MAX_OUTPUT_BYTES", "garbage")
	if maxOutputBytes() != defaultMaxOutputBytes {
		t.Errorf("bad value should fall back to default")
	}
}

func TestRedactSecretText(t *testing.T) {
	secret := "AKIAIOSFODNN7EXAMPLE"
	in := "aws_key = " + secret
	got := redactSecretText(in)
	if strings.Contains(got, secret) {
		t.Fatalf("raw secret leaked: %q", got)
	}
	if !strings.Contains(got, "…REDACTED…") {
		t.Errorf("expected redaction marker, got %q", got)
	}
	if !strings.Contains(got, "aws_key = ") {
		t.Errorf("context should survive, got %q", got)
	}
	// Short tokens are left intact (not secret-looking).
	if redactSecretText("port = 8080") != "port = 8080" {
		t.Errorf("short tokens should not be redacted")
	}
}

func TestExtraArgs(t *testing.T) {
	t.Setenv("QUORUM_CHECKOV_ARGS", "--framework terraform --bc-api-key k")
	got := extraArgs("checkov")
	want := []string{"--framework", "terraform", "--bc-api-key", "k"}
	if len(got) != len(want) {
		t.Fatalf("extraArgs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("extraArgs[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	// Unset scanner -> no args. (trivy env not set in this test.)
	if a := extraArgs("trivy"); a != nil {
		t.Errorf("extraArgs(trivy) = %v, want nil", a)
	}
}

// A scanner name with a hyphen must map to a valid POSIX env var (hyphen -> _),
// otherwise the passthrough is unreachable (no shell can set QUORUM_KUBE-SCORE_ARGS).
func TestArgsEnvNameHyphen(t *testing.T) {
	if got, want := argsEnvName("kube-score"), "QUORUM_KUBE_SCORE_ARGS"; got != want {
		t.Fatalf("argsEnvName(kube-score) = %q, want %q", got, want)
	}
	t.Setenv("QUORUM_KUBE_SCORE_ARGS", "--output-version v2")
	got := extraArgs("kube-score")
	want := []string{"--output-version", "v2"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("extraArgs(kube-score) = %v, want %v", got, want)
	}
}

// Contract tests: parse versioned fixtures of each tool's real output. When a
// scanner changes its format, these break before production does (DESIGN §5).

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return b
}

func TestTrivyParse(t *testing.T) {
	findings, err := trivy{}.parse(readFixture(t, "trivy_image.json"), "0.50.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 findings, got %d", len(findings))
	}

	v := findFirst(findings, model.TypeVuln)
	if v == nil {
		t.Fatal("no VULN finding")
	}
	if v.VulnID != "CVE-2021-44228" {
		t.Errorf("VulnID = %q", v.VulnID)
	}
	if v.PURL != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
		t.Errorf("PURL = %q", v.PURL)
	}
	if v.Severity != model.SevCritical {
		t.Errorf("Severity = %q", v.Severity)
	}
	if v.CVSS != 10.0 {
		t.Errorf("CVSS = %v", v.CVSS)
	}
	if !v.Confirmed {
		t.Error("expected Confirmed (DataSource present)")
	}

	m := findFirst(findings, model.TypeMisconfig)
	if m == nil {
		t.Fatal("no MISCONFIG finding")
	}
	if m.CanonicalControl != "AVD-AWS-0086" {
		t.Errorf("CanonicalControl = %q (Trivy should pass AVD through)", m.CanonicalControl)
	}
	if m.Resource.Address != "aws_s3_bucket.data" {
		t.Errorf("Resource.Address = %q", m.Resource.Address)
	}
}

func TestGrypeParse(t *testing.T) {
	findings, err := grype{}.parse(readFixture(t, "grype_image.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.VulnID != "GHSA-jfh8-c2jp-5v3q" {
		t.Errorf("VulnID = %q (raw id before alias resolution)", f.VulnID)
	}
	if len(f.Aliases) != 1 || f.Aliases[0] != "CVE-2021-44228" {
		t.Errorf("Aliases = %v", f.Aliases)
	}
	if !f.Confirmed {
		t.Error("expected Confirmed (CVE in relatedVulnerabilities)")
	}
	if f.ScannerVersion != "0.74.0" {
		t.Errorf("version should fall back to descriptor: %q", f.ScannerVersion)
	}
}

func findFirst(fs []model.Finding, typ model.FindingType) *model.Finding {
	for i := range fs {
		if fs[i].Type == typ {
			return &fs[i]
		}
	}
	return nil
}
