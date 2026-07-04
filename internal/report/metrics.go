package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/orchestrator"
)

// AdviceMetrics carries advisory-layer telemetry that is not derivable from the
// findings alone (the verify-the-fix loop counters and the provider used). It is
// nil when --advice was off, in which case no advice metrics are emitted and the
// output is unchanged.
type AdviceMetrics struct {
	Provider    string // none | local | remote
	FixProposed int
	FixVerified int
}

// WriteMetrics emits the scan result as Prometheus text-format metrics, suitable
// for a node_exporter textfile collector or a Pushgateway. This is exportable
// telemetry for a CLI that has no long-running process to scrape. adv is nil
// unless --advice ran.
func WriteMetrics(w io.Writer, res *orchestrator.Result, adv *AdviceMetrics) error {
	var b strings.Builder

	b.WriteString("# HELP quorum_scan_duration_seconds Total scan wall-clock time in seconds.\n")
	b.WriteString("# TYPE quorum_scan_duration_seconds gauge\n")
	fmt.Fprintf(&b, "quorum_scan_duration_seconds %g\n", res.Duration.Seconds())

	b.WriteString("# HELP quorum_scanner_up 1 if the scanner ran, else 0 (skipped/unavailable/error/timeout).\n")
	b.WriteString("# TYPE quorum_scanner_up gauge\n")
	for _, r := range res.Runs {
		up := 0
		if r.Status == "ran" {
			up = 1
		}
		fmt.Fprintf(&b, "quorum_scanner_up{scanner=%q,status=%q} %d\n", r.Name, r.Status, up)
	}

	b.WriteString("# HELP quorum_scanner_findings Raw findings reported per scanner (pre-consensus).\n")
	b.WriteString("# TYPE quorum_scanner_findings gauge\n")
	for _, r := range res.Runs {
		fmt.Fprintf(&b, "quorum_scanner_findings{scanner=%q} %d\n", r.Name, r.Findings)
	}

	b.WriteString("# HELP quorum_scanner_duration_seconds Per-scanner duration in seconds.\n")
	b.WriteString("# TYPE quorum_scanner_duration_seconds gauge\n")
	for _, r := range res.Runs {
		fmt.Fprintf(&b, "quorum_scanner_duration_seconds{scanner=%q} %g\n", r.Name, r.Duration.Seconds())
	}

	b.WriteString("# HELP quorum_findings_after_consensus Findings remaining after consensus merge.\n")
	b.WriteString("# TYPE quorum_findings_after_consensus gauge\n")
	fmt.Fprintf(&b, "quorum_findings_after_consensus %d\n", len(res.Merged))

	bySev := map[model.Severity]int{}
	multi := 0
	for _, m := range res.Merged {
		bySev[m.Severity]++
		if m.DetectionCount > 1 {
			multi++
		}
	}
	b.WriteString("# HELP quorum_findings_total Consensus findings by severity.\n")
	b.WriteString("# TYPE quorum_findings_total gauge\n")
	for _, s := range []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow, model.SevInfo} {
		fmt.Fprintf(&b, "quorum_findings_total{severity=%q} %d\n", string(s), bySev[s])
	}

	b.WriteString("# HELP quorum_multi_detected Consensus findings corroborated by more than one scanner.\n")
	b.WriteString("# TYPE quorum_multi_detected gauge\n")
	fmt.Fprintf(&b, "quorum_multi_detected %d\n", multi)

	// Advisory-layer metrics (only when --advice ran, so default output is
	// unchanged). Counts by attachment kind come from the findings; the
	// verify-the-fix counters and provider come from the advisor run.
	if adv != nil {
		var remediation, references, recommendation int
		for _, m := range res.Merged {
			if m.Remediation != nil {
				remediation++
			}
			if len(m.References) > 0 {
				references++
			}
			if m.Advice != nil {
				recommendation++
			}
		}
		b.WriteString("# HELP quorum_advice_enriched Findings that gained an advisory attachment, by kind.\n")
		b.WriteString("# TYPE quorum_advice_enriched gauge\n")
		fmt.Fprintf(&b, "quorum_advice_enriched{kind=%q} %d\n", "remediation", remediation)
		fmt.Fprintf(&b, "quorum_advice_enriched{kind=%q} %d\n", "references", references)
		fmt.Fprintf(&b, "quorum_advice_enriched{kind=%q} %d\n", "recommendation", recommendation)

		if adv.Provider != "" && adv.Provider != "none" {
			b.WriteString("# HELP quorum_advice_provider The AI recommendation provider used (1 = active).\n")
			b.WriteString("# TYPE quorum_advice_provider gauge\n")
			fmt.Fprintf(&b, "quorum_advice_provider{provider=%q} 1\n", adv.Provider)

			b.WriteString("# HELP quorum_advice_fix AI suggested fixes by verify-the-fix stage.\n")
			b.WriteString("# TYPE quorum_advice_fix gauge\n")
			fmt.Fprintf(&b, "quorum_advice_fix{stage=%q} %d\n", "proposed", adv.FixProposed)
			fmt.Fprintf(&b, "quorum_advice_fix{stage=%q} %d\n", "verified", adv.FixVerified)
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}
