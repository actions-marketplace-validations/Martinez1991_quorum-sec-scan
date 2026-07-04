package enrich

import (
	"testing"

	"github.com/quorum-sec/quorum/internal/model"
)

func merged(t model.FindingType, control, category, ruleID string) model.MergedFinding {
	return model.MergedFinding{
		Type: t,
		Members: []model.Finding{{
			Type: t, CanonicalControl: control, Category: category, RuleID: ruleID,
		}},
	}
}

// The bundled knowledge pack must load and attach a control-specific remediation
// plus OWASP references to a known AWS control.
func TestEnrichRealPackControl(t *testing.T) {
	kb, err := Load("../../knowledge")
	if err != nil {
		t.Fatal(err)
	}
	if kb.Len() == 0 {
		t.Fatal("knowledge pack loaded 0 entries")
	}
	m := merged(model.TypeMisconfig, "AVD-AWS-0088", "encryption", "")
	if !kb.enrichOne(&m) {
		t.Fatal("expected AVD-AWS-0088 to be enriched")
	}
	if m.Remediation == nil || m.Remediation.Source != "template" {
		t.Fatalf("remediation missing/wrong source: %+v", m.Remediation)
	}
	if m.Remediation.Snippet == "" {
		t.Error("expected a remediation snippet for AVD-AWS-0088")
	}
	if len(m.References) == 0 {
		t.Error("expected OWASP references for AVD-AWS-0088")
	}
}

// A finding with no matching control/category/rule/type gets nothing (no guess).
// Azure/GCP controls (added in the expanded pack) resolve to a template.
func TestEnrichAzureGCP(t *testing.T) {
	kb, err := Load("../../knowledge")
	if err != nil {
		t.Fatal(err)
	}
	for _, control := range []string{"AVD-AZU-0059", "AVD-AZU-0016", "AVD-GCP-0002", "AVD-GCP-0071", "AVD-GCP-0015"} {
		m := merged(model.TypeMisconfig, control, "", "")
		if !kb.enrichOne(&m) || m.Remediation == nil || m.Remediation.Source != "template" {
			t.Errorf("no template remediation for %s: %+v", control, m.Remediation)
		}
	}
}

func TestEnrichNoMatch(t *testing.T) {
	kb, err := Load("../../knowledge")
	if err != nil {
		t.Fatal(err)
	}
	m := merged(model.TypeMisconfig, "AVD-XYZ-9999", "unknown-cat", "no-such-rule")
	// type MISCONFIG has a fallback ref, so this WILL match by type. Use a bogus
	// type to prove the true no-op path.
	m.Type = "BOGUS_TYPE"
	m.Members[0].Type = "BOGUS_TYPE"
	if kb.enrichOne(&m) {
		t.Fatalf("did not expect enrichment: %+v / %+v", m.Remediation, m.References)
	}
}

// Type-level fallback attaches references even with no control match.
func TestEnrichTypeFallback(t *testing.T) {
	kb, err := Load("../../knowledge")
	if err != nil {
		t.Fatal(err)
	}
	m := merged(model.TypeVuln, "", "", "")
	if !kb.enrichOne(&m) {
		t.Fatal("expected VULN type fallback to attach a reference")
	}
	if len(m.References) == 0 {
		t.Error("expected a reference from the VULN type fallback")
	}
}

// Enrichment must be deterministic: same input twice → identical references order.
func TestEnrichDeterministic(t *testing.T) {
	kb, err := Load("../../knowledge")
	if err != nil {
		t.Fatal(err)
	}
	a := merged(model.TypeMisconfig, "AVD-AWS-0057", "iam", "")
	b := merged(model.TypeMisconfig, "AVD-AWS-0057", "iam", "")
	kb.enrichOne(&a)
	kb.enrichOne(&b)
	if len(a.References) != len(b.References) {
		t.Fatalf("ref count differs: %d vs %d", len(a.References), len(b.References))
	}
	for i := range a.References {
		if a.References[i] != b.References[i] {
			t.Fatalf("ref order differs at %d: %+v vs %+v", i, a.References[i], b.References[i])
		}
	}
}

// An empty KB never enriches (guards the "byte-identical without --advice" path).
func TestEmptyKBNoOp(t *testing.T) {
	kb := New()
	m := merged(model.TypeMisconfig, "AVD-AWS-0088", "encryption", "")
	if kb.Enrich([]model.MergedFinding{m}) != 0 {
		t.Fatal("empty KB should enrich nothing")
	}
}
