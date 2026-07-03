package crosswalk

import (
	"os"
	"path/filepath"
	"testing"
)

const sampleYAML = `
- canonicalControl: AVD-AWS-0086
  category: public-access
  cwe: CWE-732
  title: "S3 public access"
  ids:
    checkov: [CKV_AWS_53, CKV_AWS_54]
    trivy:   [AVD-AWS-0086]
`

func TestLoadAndResolve(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "aws.yaml"), []byte(sampleYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	// A non-yaml file must be ignored.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignore me"), 0o600); err != nil {
		t.Fatal(err)
	}

	cw, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cw.Len() != 3 { // CKV_AWS_53, CKV_AWS_54, AVD-AWS-0086
		t.Fatalf("Len = %d, want 3", cw.Len())
	}

	r, ok := cw.Resolve("checkov", "CKV_AWS_53")
	if !ok {
		t.Fatal("expected CKV_AWS_53 to resolve")
	}
	if r.Control != "AVD-AWS-0086" || r.Category != "public-access" || r.CWE != "CWE-732" {
		t.Errorf("resolution = %+v", r)
	}

	// Scanner name is case-insensitive; the rule id is matched verbatim.
	if _, ok := cw.Resolve("CHECKOV", "CKV_AWS_54"); !ok {
		t.Error("expected case-insensitive scanner match")
	}

	// Unknown rule -> not found (never guessed).
	if _, ok := cw.Resolve("checkov", "CKV_AWS_999"); ok {
		t.Error("unknown rule must not resolve")
	}
}

const versionedYAML = `
schemaVersion: 1
controls:
  - canonicalControl: AVD-AWS-0090
    category: encryption
    ids:
      kics: ["uuid-abc"]
      trivy: [AVD-AWS-0090]
`

func TestLoadVersionedDocument(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "v.yaml"), []byte(versionedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cw, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cw.Len() != 2 {
		t.Fatalf("Len = %d, want 2", cw.Len())
	}
	r, ok := cw.Resolve("kics", "uuid-abc")
	if !ok || r.Control != "AVD-AWS-0090" || r.Category != "encryption" {
		t.Errorf("versioned resolve = %+v ok=%v", r, ok)
	}
}

func TestLoadMissingDirIsEmptyNotError(t *testing.T) {
	cw, err := Load(filepath.Join(t.TempDir(), "nope"))
	if err != nil {
		t.Fatalf("missing dir should not error: %v", err)
	}
	if cw.Len() != 0 {
		t.Errorf("Len = %d, want 0", cw.Len())
	}
}
