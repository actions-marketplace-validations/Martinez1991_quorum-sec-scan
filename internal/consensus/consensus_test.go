package consensus

import (
	"testing"

	"github.com/quorum-sec/quorum/internal/model"
)

func vuln(scanner, key string, sev model.Severity) model.Finding {
	return model.Finding{
		Type: model.TypeVuln, Scanner: scanner, CorrelationKey: key,
		Severity: sev, Title: "t", VulnID: "CVE-2021-1", CVSS: 9.1,
	}
}

func TestMergeGroupsAndCountsDistinctScanners(t *testing.T) {
	in := []model.Finding{
		vuln("trivy", "K1", model.SevHigh),
		vuln("grype", "K1", model.SevCritical), // same key, different engine
		vuln("grype", "K1", model.SevLow),      // same key + same engine -> not a new detection
		vuln("checkov", "K2", model.SevMedium),
	}
	out := Merge(in)
	if len(out) != 2 {
		t.Fatalf("got %d groups, want 2", len(out))
	}

	byKey := map[string]model.MergedFinding{}
	for _, m := range out {
		byKey[m.CorrelationKey] = m
	}

	k1 := byKey["K1"]
	if k1.DetectionCount != 2 {
		t.Errorf("K1 detectionCount = %d, want 2 (trivy+grype, grype not double-counted)", k1.DetectionCount)
	}
	if k1.Severity != model.SevCritical {
		t.Errorf("K1 severity = %q, want CRITICAL (max aggregated)", k1.Severity)
	}
	if k1.Confidence <= 0 || k1.Confidence > 1 {
		t.Errorf("K1 confidence = %v, want (0,1]", k1.Confidence)
	}

	// Sorted: CRITICAL group before MEDIUM group.
	if out[0].CorrelationKey != "K1" {
		t.Errorf("expected K1 (CRITICAL) sorted first, got %q", out[0].CorrelationKey)
	}
}

func TestMergeDiversityRaisesConfidence(t *testing.T) {
	// Same severity/key shape, but cross-family (sca+iac) should beat single-family.
	crossFamily := Merge([]model.Finding{
		{Type: model.TypeMisconfig, Scanner: "trivy", CorrelationKey: "C", Severity: model.SevHigh, Title: "x"},
		{Type: model.TypeMisconfig, Scanner: "checkov", CorrelationKey: "C", Severity: model.SevHigh, Title: "x"},
	})
	sameFamily := Merge([]model.Finding{
		{Type: model.TypeVuln, Scanner: "trivy", CorrelationKey: "D", Severity: model.SevHigh, Title: "x"},
		{Type: model.TypeVuln, Scanner: "grype", CorrelationKey: "D", Severity: model.SevHigh, Title: "x"},
	})
	if crossFamily[0].Confidence <= sameFamily[0].Confidence {
		t.Errorf("cross-family confidence %v should exceed same-family %v",
			crossFamily[0].Confidence, sameFamily[0].Confidence)
	}
}
