package evals

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/quorum-sec/quorum/internal/advisor"
	"github.com/quorum-sec/quorum/internal/enrich"
	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/rag"
)

// goldenCases is the fixed evaluation set: representative controls across AWS,
// Azure, GCP, k8s and image, plus a VULN (type fallback). Each declares the
// OWASP reference we expect the deterministic layer to attach.
func goldenCases() []Case {
	return []Case{
		{Name: "s3-sse", Control: "AVD-AWS-0088", Category: "encryption", Type: model.TypeMisconfig, Title: "S3 without encryption", WantRemedy: true, WantRefSubstr: "Cryptographic_Failures"},
		{Name: "iam-wildcard", Control: "AVD-AWS-0057", Category: "iam", Type: model.TypeMisconfig, Title: "IAM wildcard", WantRemedy: true, WantRefSubstr: "Authorization_Cheat_Sheet"},
		{Name: "sg-ingress", Control: "AVD-AWS-0107", Category: "network", Type: model.TypeMisconfig, Title: "SG open ingress", WantRemedy: true, WantRefSubstr: "Broken_Access_Control"},
		{Name: "vpc-flow", Control: "AVD-AWS-0178", Category: "logging", Type: model.TypeMisconfig, Title: "No VPC flow logs", WantRemedy: true, WantRefSubstr: "Security_Logging"},
		{Name: "azu-https", Control: "AVD-AZU-0059", Category: "encryption", Type: model.TypeMisconfig, Title: "Storage no HTTPS", WantRemedy: true, WantRefSubstr: "Cryptographic_Failures"},
		{Name: "azu-kv", Control: "AVD-AZU-0016", Category: "data-protection", Type: model.TypeMisconfig, Title: "Key Vault no purge protection", WantRemedy: true, WantRefSubstr: "Secrets_Management"},
		{Name: "gcp-ssh", Control: "AVD-GCP-0071", Category: "network", Type: model.TypeMisconfig, Title: "GCP SSH open", WantRemedy: true, WantRefSubstr: "Broken_Access_Control"},
		{Name: "gcp-sql-ssl", Control: "AVD-GCP-0015", Category: "encryption", Type: model.TypeMisconfig, Title: "Cloud SQL no SSL", WantRemedy: true, WantRefSubstr: "Transport_Layer_Security"},
		{Name: "k8s-priv", Control: "C-0057", Category: "", Type: model.TypeK8sPosture, Title: "Privileged container", WantRemedy: true, WantRefSubstr: "Kubernetes_Security_Cheat_Sheet"},
		{Name: "k8s-rofs", Control: "C-0017", Category: "", Type: model.TypeK8sPosture, Title: "Root FS writable", WantRemedy: true, WantRefSubstr: "Kubernetes_Security_Cheat_Sheet"},
		{Name: "img-user", Control: "CIS-DI-0001", Category: "", Type: model.TypeImgHardening, Title: "No USER in Dockerfile", WantRemedy: true, WantRefSubstr: "Docker_Security_Cheat_Sheet"},
		{Name: "vuln", Control: "", Category: "", Type: model.TypeVuln, Title: "CVE in dependency", WantRemedy: false, WantRefSubstr: "Vulnerable_and_Outdated"},
	}
}

func TestDeterministicEval(t *testing.T) {
	kb, err := enrich.Load("../../knowledge")
	if err != nil {
		t.Fatal(err)
	}
	corpus, err := rag.Load("../../knowledge/owasp")
	if err != nil {
		t.Fatal(err)
	}
	rep := RunDeterministic(kb, rag.NewLexical(corpus), goldenCases())

	t.Logf("EVAL(deterministic): cases=%d | remediation %d/%d (%.0f%%) | ref-relevance %d/%d (%.0f%%) | any-ref %d/%d",
		rep.Total, rep.RemedyHit, rep.RemedyWant, 100*rep.RemedyCoverage(),
		rep.RefHit, rep.RefWant, 100*rep.RefRelevance(), rep.AnyRefTotal, rep.Total)

	// Thresholds: every control we ship a template for must produce one, and the
	// expected OWASP reference must be attached.
	if rep.RemedyCoverage() < 1.0 {
		t.Errorf("remediation coverage %.2f < 1.0 — a bundled template did not resolve", rep.RemedyCoverage())
	}
	if rep.RefRelevance() < 0.9 {
		t.Errorf("reference relevance %.2f < 0.90", rep.RefRelevance())
	}
	if rep.AnyRefTotal != rep.Total {
		t.Errorf("only %d/%d cases got any OWASP reference", rep.AnyRefTotal, rep.Total)
	}
}

// --- verify-the-fix rate eval (advisor with fakes + temp files) ---

type patchClient struct{}

func (patchClient) Complete(_ context.Context, _, _ string) (string, error) { return "PATCHED\n", nil }
func (patchClient) Model() string                                           { return "eval-model" }

// passK returns "finding gone" for the first K re-scans and "still present" after,
// giving a deterministic verified/proposed ratio.
type passK struct {
	control string
	seen    int
	k       int
}

func (r *passK) Rescan(_ context.Context, _, _ string) ([]model.Finding, error) {
	r.seen++
	if r.seen <= r.k {
		return nil, nil // fix verified
	}
	return []model.Finding{{CanonicalControl: r.control}}, nil // still present
}

func TestVerifyFixRateEval(t *testing.T) {
	const n, k = 5, 3
	const control = "AVD-AWS-0088"
	base := t.TempDir()
	merged := make([]model.MergedFinding, n)
	for i := 0; i < n; i++ {
		f := fmt.Sprintf("res%d.tf", i)
		if err := os.WriteFile(filepath.Join(base, f), []byte("bad hcl\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		merged[i] = model.MergedFinding{
			Type: model.TypeMisconfig, Title: "misconfig", Fingerprint: f,
			Members: []model.Finding{{Scanner: "trivy", CanonicalControl: control, Location: model.Location{File: f}}},
		}
	}
	a := advisor.New(advisor.Options{
		Client: patchClient{}, Fix: true, BaseDir: base,
		Rescanner: &passK{control: control, k: k},
	})
	st := a.Enrich(context.Background(), merged)

	rate := float64(st.FixVerified) / float64(st.FixProposed)
	t.Logf("EVAL(verify-the-fix): proposed=%d verified=%d rate=%.0f%%", st.FixProposed, st.FixVerified, 100*rate)
	if st.FixProposed != n {
		t.Errorf("proposed=%d, want %d", st.FixProposed, n)
	}
	if st.FixVerified != k {
		t.Errorf("verified=%d, want %d", st.FixVerified, k)
	}
}
