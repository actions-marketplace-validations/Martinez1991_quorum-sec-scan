package report

import (
	"strings"
	"testing"
	"time"

	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/orchestrator"
)

func TestWriteMetrics(t *testing.T) {
	res := &orchestrator.Result{
		Duration: 2 * time.Second,
		Runs: []orchestrator.ScannerRun{
			{Name: "grype", Status: "ran", Findings: 3, Duration: 1500 * time.Millisecond},
			{Name: "dockle", Status: "skipped", Findings: 0},
		},
		Merged: []model.MergedFinding{
			{Severity: model.SevCritical, DetectionCount: 2},
			{Severity: model.SevHigh, DetectionCount: 1},
		},
	}
	var b strings.Builder
	if err := WriteMetrics(&b, res, nil); err != nil {
		t.Fatal(err)
	}
	out := b.String()

	for _, want := range []string{
		"quorum_scan_duration_seconds 2\n",
		`quorum_scanner_up{scanner="grype",status="ran"} 1`,
		`quorum_scanner_up{scanner="dockle",status="skipped"} 0`,
		`quorum_scanner_findings{scanner="grype"} 3`,
		`quorum_scanner_duration_seconds{scanner="grype"} 1.5`,
		"quorum_findings_after_consensus 2\n",
		`quorum_findings_total{severity="CRITICAL"} 1`,
		`quorum_findings_total{severity="HIGH"} 1`,
		`quorum_findings_total{severity="LOW"} 0`,
		"quorum_multi_detected 1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q\n---\n%s", want, out)
		}
	}
	// Prometheus requires HELP/TYPE before samples.
	if !strings.Contains(out, "# TYPE quorum_scanner_up gauge") {
		t.Error("missing TYPE header")
	}
	// Without advice metrics, no advice block leaks.
	if strings.Contains(out, "quorum_advice_") {
		t.Error("advice metrics leaked when adv is nil")
	}
}

func TestWriteMetricsAdvice(t *testing.T) {
	res := &orchestrator.Result{
		Merged: []model.MergedFinding{
			{Severity: model.SevHigh, Remediation: &model.Remediation{Source: "template"}, References: []model.DocRef{{URL: "u"}}, Advice: &model.Advice{Provider: "local"}},
			{Severity: model.SevLow, References: []model.DocRef{{URL: "v"}}},
		},
	}
	var b strings.Builder
	if err := WriteMetrics(&b, res, &AdviceMetrics{Provider: "local", FixProposed: 3, FixVerified: 2}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`quorum_advice_enriched{kind="remediation"} 1`,
		`quorum_advice_enriched{kind="references"} 2`,
		`quorum_advice_enriched{kind="recommendation"} 1`,
		`quorum_advice_provider{provider="local"} 1`,
		`quorum_advice_fix{stage="proposed"} 3`,
		`quorum_advice_fix{stage="verified"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("advice metrics missing %q\n---\n%s", want, out)
		}
	}
}

// Provider=none (Phase 0/2, no model) emits enrichment counts but no provider/fix.
func TestWriteMetricsAdviceNoProvider(t *testing.T) {
	res := &orchestrator.Result{Merged: []model.MergedFinding{
		{Remediation: &model.Remediation{Source: "template"}},
	}}
	var b strings.Builder
	WriteMetrics(&b, res, &AdviceMetrics{Provider: "none"})
	out := b.String()
	if !strings.Contains(out, `quorum_advice_enriched{kind="remediation"} 1`) {
		t.Error("missing enrichment count for provider=none")
	}
	if strings.Contains(out, "quorum_advice_provider") || strings.Contains(out, "quorum_advice_fix") {
		t.Error("provider/fix metrics should be absent when provider=none")
	}
}
