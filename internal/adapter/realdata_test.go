package adapter

import (
	"context"
	"strings"
	"testing"

	"github.com/quorum-sec/quorum/internal/alias"
	"github.com/quorum-sec/quorum/internal/cache"
	"github.com/quorum-sec/quorum/internal/consensus"
	"github.com/quorum-sec/quorum/internal/correlate"
	"github.com/quorum-sec/quorum/internal/crosswalk"
	"github.com/quorum-sec/quorum/internal/model"
)

// These tests parse REAL scanner output (captured from Trivy/Checkov/KICS/Grype
// run via their official Docker images against examples/terraform and
// alpine:3.10) and drive it through the real correlation + crosswalk + consensus
// pipeline. They are the proof that consensus actually happens on real data, and
// they break if a tool's output format drifts.

// loadRealCrosswalk loads the repo's shipped crosswalk (../../crosswalk).
func loadRealCrosswalk(t *testing.T) *crosswalk.Crosswalk {
	t.Helper()
	cw, err := crosswalk.Load("../../crosswalk")
	if err != nil {
		t.Fatalf("load crosswalk: %v", err)
	}
	if cw.Len() == 0 {
		t.Fatal("crosswalk loaded 0 rules")
	}
	return cw
}

// offlineCorrelator: real crosswalk, alias resolver with no network (relies on
// finding-local aliases — enough for OS-package CVEs that match directly).
func offlineCorrelator(t *testing.T) *correlate.Correlator {
	return correlate.New(alias.New(cache.Open(""), nil), loadRealCrosswalk(t))
}

func TestRealParse_Counts(t *testing.T) {
	cases := []struct {
		name    string
		parse   func() ([]model.Finding, error)
		want    int
		wantTyp model.FindingType
	}{
		{"trivy-iac", func() ([]model.Finding, error) { return trivy{}.parse(readFixture(t, "iac_trivy.json"), "x") }, 12, model.TypeMisconfig},
		{"checkov-iac", func() ([]model.Finding, error) { return checkov{}.parse(readFixture(t, "iac_checkov.json"), "x") }, 17, model.TypeMisconfig},
		{"kics-iac", func() ([]model.Finding, error) { return kics{}.parse(readFixture(t, "iac_kics.json"), "x") }, 9, model.TypeMisconfig},
		{"trivy-sca", func() ([]model.Finding, error) { return trivy{}.parse(readFixture(t, "sca_trivy_alpine.json"), "x") }, 1, model.TypeVuln},
		{"grype-sca", func() ([]model.Finding, error) { return grype{}.parse(readFixture(t, "sca_grype_alpine.json"), "x") }, 1, model.TypeVuln},
		{"polaris-k8s", func() ([]model.Finding, error) { return polaris{}.parse(readFixture(t, "k8s_polaris.json"), "x") }, 3, model.TypeK8sPosture},
		{"kubescore-k8s", func() ([]model.Finding, error) { return kubeScore{}.parse(readFixture(t, "k8s_kubescore.json"), "x") }, 2, model.TypeK8sPosture},
		{"tfsec-iac", func() ([]model.Finding, error) { return tfsec{}.parse(readFixture(t, "iac_tfsec.json"), "x") }, 2, model.TypeMisconfig},
		{"terrascan-iac", func() ([]model.Finding, error) { return terrascan{}.parse(readFixture(t, "iac_terrascan.json"), "x") }, 2, model.TypeMisconfig},
		{"regula-iac", func() ([]model.Finding, error) { return regula{}.parse(readFixture(t, "iac_regula.json"), "x") }, 2, model.TypeMisconfig},
		{"conftest-policy", func() ([]model.Finding, error) { return conftest{}.parse(readFixture(t, "policy_conftest.json"), "x") }, 2, model.TypeMisconfig},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs, err := c.parse()
			if err != nil {
				t.Fatal(err)
			}
			if len(fs) != c.want {
				t.Fatalf("got %d findings, want %d", len(fs), c.want)
			}
			for _, f := range fs {
				if f.Type != c.wantTyp {
					t.Errorf("finding type = %q, want %q", f.Type, c.wantTyp)
				}
				if f.Scanner == "" || f.Title == "" {
					t.Errorf("finding missing scanner/title: %+v", f)
				}
			}
		})
	}
}

// TestRealIaCConsensus: Trivy + Checkov + KICS over the same Terraform must
// reach 3-way consensus on the controls that all three engines cover, after
// the crosswalk reconciles their differing rule ids, file paths and resource
// identities.
func TestRealIaCConsensus(t *testing.T) {
	var all []model.Finding
	for name, parse := range map[string]func([]byte, string) ([]model.Finding, error){
		"iac_trivy.json":   func(b []byte, v string) ([]model.Finding, error) { return trivy{}.parse(b, v) },
		"iac_checkov.json": func(b []byte, v string) ([]model.Finding, error) { return checkov{}.parse(b, v) },
		"iac_kics.json":    func(b []byte, v string) ([]model.Finding, error) { return kics{}.parse(b, v) },
	} {
		fs, err := parse(readFixture(t, name), "x")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		all = append(all, fs...)
	}

	merged := consensus.Merge(offlineCorrelator(t).Enrich(context.Background(), all))
	byControl := indexByControl(merged)

	// Controls all three engines detect → detectionCount 3.
	for _, ctrl := range []string{"AVD-AWS-0090", "AVD-AWS-0089", "AVD-AWS-0092", "AVD-AWS-0057"} {
		m, ok := byControl[ctrl]
		if !ok {
			t.Errorf("%s: not present in merged output", ctrl)
			continue
		}
		if m.DetectionCount != 3 {
			t.Errorf("%s: detectionCount = %d (%v), want 3", ctrl, m.DetectionCount, m.DetectedBy)
		}
	}

	// Control only Trivy + Checkov cover → detectionCount 2.
	if m, ok := byControl["AVD-AWS-0132"]; !ok {
		t.Error("AVD-AWS-0132 missing")
	} else if m.DetectionCount != 2 {
		t.Errorf("AVD-AWS-0132: detectionCount = %d (%v), want 2", m.DetectionCount, m.DetectedBy)
	}
}

// TestRealSCAConsensus: the real MVP criterion — Trivy and Grype agree on
// CVE-2021-36159 in apk-tools (same package) → one finding, detectionCount 2.
func TestRealSCAConsensus(t *testing.T) {
	tf, err := trivy{}.parse(readFixture(t, "sca_trivy_alpine.json"), "x")
	if err != nil {
		t.Fatal(err)
	}
	gf, err := grype{}.parse(readFixture(t, "sca_grype_alpine.json"), "x")
	if err != nil {
		t.Fatal(err)
	}

	merged := consensus.Merge(offlineCorrelator(t).Enrich(context.Background(), append(tf, gf...)))

	var found *model.MergedFinding
	for i := range merged {
		if len(merged[i].Members) > 0 && merged[i].Members[0].VulnID == "CVE-2021-36159" {
			found = &merged[i]
			break
		}
	}
	if found == nil {
		t.Fatal("CVE-2021-36159 not in merged output")
	}
	if found.DetectionCount != 2 {
		t.Errorf("CVE-2021-36159: detectionCount = %d (%v), want 2", found.DetectionCount, found.DetectedBy)
	}
	if found.Severity != model.SevCritical {
		t.Errorf("severity = %q, want CRITICAL", found.Severity)
	}
}

// TestK8sCrosswalkConsensus: Kubescape (workload-level) and Polaris
// (container-level) findings for the same concept on the same workload must
// merge via the k8s crosswalk + object-level key → detectionCount 2.
func TestK8sCrosswalkConsensus(t *testing.T) {
	res := model.Resource{Kind: "Deployment", Name: "quorum-demo", Namespace: "default"}
	ks := model.Finding{
		Type: model.TypeK8sPosture, Scanner: "kubescape", RuleID: "C-0016",
		Severity: model.SevHigh, Title: "Allow privilege escalation", Resource: res,
	}
	pol := res
	pol.Address = "app" // Polaris reports at the container level
	polaris := model.Finding{
		Type: model.TypeK8sPosture, Scanner: "polaris", RuleID: "privilegeEscalationAllowed",
		Severity: model.SevMedium, Title: "Privilege escalation should not be allowed", Resource: pol,
	}
	merged := consensus.Merge(offlineCorrelator(t).Enrich(context.Background(), []model.Finding{ks, polaris}))

	var m *model.MergedFinding
	for i := range merged {
		if len(merged[i].Members) > 0 && merged[i].Members[0].CanonicalControl == "C-0016" {
			m = &merged[i]
			break
		}
	}
	if m == nil {
		t.Fatal("C-0016 not in merged output")
	}
	if m.DetectionCount != 2 {
		t.Errorf("detectionCount = %d (%v), want 2 (kubescape+polaris)", m.DetectionCount, m.DetectedBy)
	}
}

// TestK8sThreeWayConsensus: kubescape + polaris + kube-score all flag "privileged
// container" on the same workload → detectionCount 3 after the crosswalk.
func TestK8sThreeWayConsensus(t *testing.T) {
	res := model.Resource{Kind: "Deployment", Name: "bad-app", Namespace: "default"}
	polC := res
	polC.Address = "app"
	ksC := res
	ksC.Address = "app"
	in := []model.Finding{
		{Type: model.TypeK8sPosture, Scanner: "kubescape", RuleID: "C-0057", Severity: model.SevHigh, Title: "Privileged container", Resource: res},
		{Type: model.TypeK8sPosture, Scanner: "polaris", RuleID: "runAsPrivileged", Severity: model.SevHigh, Title: "Should not be running as privileged", Resource: polC},
		{Type: model.TypeK8sPosture, Scanner: "kube-score", RuleID: "container-security-context-privileged", Severity: model.SevHigh, Title: "The container is privileged", Resource: ksC},
	}
	merged := consensus.Merge(offlineCorrelator(t).Enrich(context.Background(), in))
	var m *model.MergedFinding
	for i := range merged {
		if len(merged[i].Members) > 0 && merged[i].Members[0].CanonicalControl == "C-0057" {
			m = &merged[i]
			break
		}
	}
	if m == nil {
		t.Fatal("C-0057 not in merged output")
	}
	if m.DetectionCount != 3 {
		t.Errorf("detectionCount = %d (%v), want 3 (kubescape+polaris+kube-score)", m.DetectionCount, m.DetectedBy)
	}
}

// TestTerrascanCrosswalkConsensus: terrascan's AC_AWS_0210 (public ACL) must
// crosswalk to AVD-AWS-0092 and merge with Trivy's native AVD finding on the
// same S3 bucket → detectionCount 2. Locks the terrascan→AVD mapping.
func TestTerrascanCrosswalkConsensus(t *testing.T) {
	terr := model.Finding{
		Type: model.TypeMisconfig, Scanner: "terrascan", RuleID: "AC_AWS_0210",
		Severity: model.SevHigh, Title: "allUsersReadAccess",
		Resource: model.Resource{Kind: "aws_s3_bucket", Address: "aws_s3_bucket.data"},
		Location: model.Location{File: "main.tf"},
	}
	tri := model.Finding{
		Type: model.TypeMisconfig, Scanner: "trivy", RuleID: "AVD-AWS-0092",
		CanonicalControl: "AVD-AWS-0092", Severity: model.SevHigh, Title: "public ACL",
		Resource: model.Resource{Kind: "aws_s3_bucket", Address: "aws_s3_bucket.data"},
		Location: model.Location{File: "main.tf"},
	}
	merged := consensus.Merge(offlineCorrelator(t).Enrich(context.Background(), []model.Finding{terr, tri}))

	var m *model.MergedFinding
	for i := range merged {
		if len(merged[i].Members) > 0 && merged[i].Members[0].CanonicalControl == "AVD-AWS-0092" {
			m = &merged[i]
			break
		}
	}
	if m == nil {
		t.Fatal("AVD-AWS-0092 not in merged output")
	}
	if m.DetectionCount != 2 {
		t.Errorf("detectionCount = %d (%v), want 2 (terrascan+trivy)", m.DetectionCount, m.DetectedBy)
	}
}

// TestTfsecDerivesAVD: tfsec findings that carry an AVD link get CanonicalControl
// set to that AVD id, so they correlate directly with Trivy (which speaks AVD).
func TestTfsecDerivesAVD(t *testing.T) {
	fs, err := tfsec{}.parse(readFixture(t, "iac_tfsec.json"), "x")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	if fs[0].CanonicalControl != "AVD-AWS-0089" {
		t.Errorf("finding 0 CanonicalControl = %q, want AVD-AWS-0089 (from link)", fs[0].CanonicalControl)
	}
	if fs[1].CanonicalControl != "" {
		t.Errorf("finding 1 (no AVD link) CanonicalControl = %q, want empty", fs[1].CanonicalControl)
	}
}

// TestTrivyV071AVDPrefix locks the format drift fix: Trivy >= ~0.60 dropped the
// AVDID field and emits bare ids like "AWS-0086" in ID; the adapter must restore
// the canonical "AVD-AWS-0086" so it correlates with the crosswalk.
func TestTrivyV071AVDPrefix(t *testing.T) {
	fs, err := trivy{}.parse(readFixture(t, "iac_trivy_v071.json"), "0.71.2")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 9 {
		t.Fatalf("got %d misconfig findings, want 9", len(fs))
	}
	sawTarget := false
	for _, f := range fs {
		if !strings.HasPrefix(f.CanonicalControl, "AVD-AWS-0") {
			t.Errorf("CanonicalControl = %q, want AVD-AWS-0… (prefix restored)", f.CanonicalControl)
		}
		if f.CanonicalControl == "AVD-AWS-0086" {
			sawTarget = true
		}
	}
	if !sawTarget {
		t.Error("expected AVD-AWS-0086 among normalized controls")
	}
}

// TestDockleParse validates the Dockle adapter against real output (alpine:3.10).
// PASS/SKIP/IGNORE rows are dropped; FATAL/WARN/INFO become findings. CIS-DI
// codes are already canonical.
func TestDockleParse(t *testing.T) {
	fs, err := dockle{}.parse(readFixture(t, "img_dockle_alpine.json"), "0.4.14")
	if err != nil {
		t.Fatal(err)
	}
	// The capture has CIS-DI-0001 (WARN) + CIS-DI-0005/0006 (INFO).
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3", len(fs))
	}
	bySev := map[string]model.Severity{}
	for _, f := range fs {
		if f.Type != model.TypeImgHardening {
			t.Errorf("%s: type = %q", f.CanonicalControl, f.Type)
		}
		bySev[f.CanonicalControl] = f.Severity
	}
	if bySev["CIS-DI-0001"] != model.SevMedium {
		t.Errorf("CIS-DI-0001 severity = %q, want MEDIUM (WARN)", bySev["CIS-DI-0001"])
	}
	if bySev["CIS-DI-0005"] != model.SevLow {
		t.Errorf("CIS-DI-0005 severity = %q, want LOW (INFO)", bySev["CIS-DI-0005"])
	}
}

func indexByControl(merged []model.MergedFinding) map[string]model.MergedFinding {
	out := map[string]model.MergedFinding{}
	for _, m := range merged {
		if len(m.Members) > 0 && m.Members[0].CanonicalControl != "" {
			out[m.Members[0].CanonicalControl] = m
		}
	}
	return out
}
