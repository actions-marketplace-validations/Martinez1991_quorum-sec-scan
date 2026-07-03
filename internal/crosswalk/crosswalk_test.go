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

// TestShippedCrosswalkResolves loads the repo's real crosswalk/ dir (aws + azure
// + gcp + k8s) and checks representative multi-cloud mappings resolve. Locks the
// shipped data so a bad edit breaks a test.
func TestShippedCrosswalkResolves(t *testing.T) {
	cw, err := Load("../../crosswalk")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ scanner, rule, want string }{
		{"checkov", "CKV_AWS_16", "AVD-AWS-0080"},                         // RDS encryption
		{"regula", "FG_R00278", "AVD-AWS-0180"},                           // RDS public
		{"checkov", "CKV_AZURE_3", "AVD-AZU-0059"},                        // Azure secure transfer
		{"kics", "8263f146-5e03-43e0-9cfe-db960d56d1e7", "AVD-AZU-0011"},  // Azure min TLS
		{"terrascan", "AC_GCP_0234", "AVD-GCP-0002"},                      // GCP uniform access
		{"kics", "678fd659-96f2-454a-a2a0-c2571f83a4a3", "AVD-GCP-0070"},  // GCP RDP
		{"kube-score", "container-security-context-privileged", "C-0057"}, // k8s privileged
		{"terrascan", "AC_AWS_0160", "AVD-AWS-0065"},                      // KMS rotation
		{"checkov", "CKV_AWS_36", "AVD-AWS-0016"},                         // CloudTrail log validation
		{"regula", "FG_R00054", "AVD-AWS-0178"},                           // VPC flow logs
		{"checkov", "CKV_AZURE_110", "AVD-AZU-0016"},                      // Key Vault purge protection
		{"terrascan", "AC_GCP_0003", "AVD-GCP-0015"},                      // Cloud SQL SSL
		{"polaris", "hostNetworkSet", "C-0041"},                           // k8s host network
		{"polaris", "hostIPCSet", "C-0038"},                               // k8s host PID/IPC
		{"polaris", "sensitiveContainerEnvVar", "C-0012"},                 // k8s hardcoded secret in env
		{"kubescape", "C-0012", "C-0012"},                                 // k8s secrets (self)
	}
	for _, c := range cases {
		r, ok := cw.Resolve(c.scanner, c.rule)
		if !ok || r.Control != c.want {
			t.Errorf("Resolve(%q,%q) = %q,%v; want %q", c.scanner, c.rule, r.Control, ok, c.want)
		}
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
