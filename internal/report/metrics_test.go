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
	if err := WriteMetrics(&b, res); err != nil {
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
}
