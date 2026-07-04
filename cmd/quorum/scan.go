package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/quorum-sec/quorum/internal/adapter"
	"github.com/quorum-sec/quorum/internal/advisor"
	"github.com/quorum-sec/quorum/internal/alias"
	"github.com/quorum-sec/quorum/internal/cache"
	"github.com/quorum-sec/quorum/internal/correlate"
	"github.com/quorum-sec/quorum/internal/crosswalk"
	"github.com/quorum-sec/quorum/internal/enrich"
	"github.com/quorum-sec/quorum/internal/filter"
	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/orchestrator"
	"github.com/quorum-sec/quorum/internal/rag"
	"github.com/quorum-sec/quorum/internal/report"
	"github.com/quorum-sec/quorum/internal/severity"
	"github.com/spf13/cobra"
)

type scanFlags struct {
	targetType        string
	scanners          string
	format            string
	output            string
	failOn            string
	minSev            string
	baseline          string
	crosswalk         string
	knowledge         string
	cachePath         string
	metrics           string
	logFormat         string
	timeout           time.Duration
	offline           bool
	advice            bool
	adviceProvider    string
	adviceEndpoint    string
	adviceModel       string
	adviceEmbedModel  string
	adviceCache       string
	adviceMax         int
	adviceAllowEgress bool
	fix               string
	quiet             bool
}

func newScanCmd() *cobra.Command {
	f := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "scan <target>",
		Short: "Scan a target with the scanner pool and emit a consensus report",
		Long: "Scan a container image, repository/IaC directory, or k8s manifests.\n" +
			"Runs every supported scanner (or those given via --scanners) in parallel,\n" +
			"correlates equivalent findings, and writes a unified report.\n\n" +
			"Exit codes: 0 = ok (or no finding met --fail-on); 1 = a finding met\n" +
			"--fail-on; 2 = usage/runtime error.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, args[0], f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.targetType, "type", "", "target type: image|repo|k8s (inferred if omitted)")
	fl.StringVar(&f.scanners, "scanners", "", "comma-separated scanners to run (default: all that support the target)")
	fl.StringVarP(&f.format, "format", "f", "sarif", "output format: sarif|json|xml")
	fl.StringVarP(&f.output, "output", "o", "", "output file (default: stdout)")
	fl.StringVar(&f.failOn, "fail-on", "", "exit non-zero if any finding is >= this severity: critical|high|medium|low")
	fl.StringVar(&f.minSev, "min-severity", "", "drop findings below this severity from the report/gating: critical|high|medium|low")
	fl.StringVar(&f.baseline, "baseline", ".quorumignore", "baseline file of fingerprints/correlationKeys to suppress")
	fl.StringVar(&f.crosswalk, "crosswalk", "./crosswalk", "directory of crosswalk mapping files")
	fl.StringVar(&f.knowledge, "knowledge", "./knowledge", "directory of advisory knowledge-pack files (remediation templates + OWASP refs)")
	fl.StringVar(&f.cachePath, "cache", defaultCachePath(), "alias resolver cache file")
	fl.StringVar(&f.metrics, "metrics", "", "write Prometheus text-format metrics to this file (telemetry)")
	fl.StringVar(&f.logFormat, "log-format", "text", "progress log format: text|json")
	fl.DurationVar(&f.timeout, "timeout", 5*time.Minute, "per-scanner timeout")
	fl.BoolVar(&f.offline, "offline", false, "disable OSV alias lookups (use scanner-local aliases + cache only)")
	fl.BoolVar(&f.advice, "advice", false, "attach deterministic remediation templates + OWASP references to findings (advisory, does not affect gating)")
	fl.StringVar(&f.adviceProvider, "advice-provider", "none", "AI recommendation provider: none|local|remote (local = on-host, e.g. Ollama; remote = external API, needs QUORUM_ADVICE_API_KEY + --advice-allow-egress)")
	fl.BoolVar(&f.adviceAllowEgress, "advice-allow-egress", false, "consent to send findings off-host: REQUIRED for --advice-provider=remote")
	fl.StringVar(&f.adviceEndpoint, "advice-endpoint", "http://localhost:11434/v1", "OpenAI-compatible base URL (local endpoint by default; for remote, set e.g. https://api.openai.com/v1)")
	fl.StringVar(&f.adviceModel, "advice-model", "qwen2.5-coder:7b", "model id for --advice-provider=local")
	fl.StringVar(&f.adviceEmbedModel, "advice-embed-model", "nomic-embed-text", "embedding model for semantic OWASP retrieval (only when the corpus ships embeddings)")
	fl.StringVar(&f.adviceCache, "advice-cache", defaultAdviceCachePath(), "cache file for AI advice (keyed by fingerprint+model)")
	fl.IntVar(&f.adviceMax, "advice-max", 50, "max findings to send to the AI provider per run (0 = no cap)")
	fl.StringVar(&f.fix, "fix", "off", "AI suggested fix mode: off|suggest (suggest emits a verified patch; never auto-applies)")
	fl.BoolVarP(&f.quiet, "quiet", "q", false, "suppress progress logs on stderr")
	return cmd
}

func runScan(cmd *cobra.Command, target string, f *scanFlags) error {
	if err := validateTargetRef(target); err != nil {
		return err
	}
	tt, err := resolveTargetType(f.targetType, target)
	if err != nil {
		return err
	}
	if f.logFormat != "text" && f.logFormat != "json" {
		return fmt.Errorf("invalid --log-format %q (want text|json)", f.logFormat)
	}
	switch f.adviceProvider {
	case "none", "local", "remote":
	default:
		return fmt.Errorf("invalid --advice-provider %q (want none|local|remote)", f.adviceProvider)
	}
	if f.fix != "off" && f.fix != "suggest" {
		return fmt.Errorf("invalid --fix %q (want off|suggest)", f.fix)
	}
	// Remote provider guardrails (Phase 3): findings leave the host, so it is
	// off by default and gated on explicit consent — and never over --offline.
	if f.advice && f.adviceProvider == "remote" {
		if f.offline {
			return fmt.Errorf("--advice-provider=remote is disabled by --offline (a remote model would send findings off-host); use --advice-provider=local")
		}
		if !f.adviceAllowEgress {
			return fmt.Errorf("--advice-provider=remote sends your findings (titles, file paths, controls) to %q; re-run with --advice-allow-egress to consent, or use --advice-provider=local", f.adviceEndpoint)
		}
		if os.Getenv("QUORUM_ADVICE_API_KEY") == "" {
			return fmt.Errorf("--advice-provider=remote needs an API key in QUORUM_ADVICE_API_KEY")
		}
		if f.fix == "suggest" {
			return fmt.Errorf("--fix is not allowed with --advice-provider=remote: it would upload file source. Use --advice-provider=local for fixes")
		}
	}
	if err := checkTargetSize(tt, target); err != nil {
		return err
	}

	var failThreshold model.Severity
	gating := false
	if f.failOn != "" {
		sev, ok := severity.Parse(f.failOn)
		if !ok {
			return fmt.Errorf("invalid --fail-on %q (want critical|high|medium|low)", f.failOn)
		}
		failThreshold = sev
		gating = true
	}

	minSeverity := model.SevUnknown
	if f.minSev != "" {
		sev, ok := severity.Parse(f.minSev)
		if !ok {
			return fmt.Errorf("invalid --min-severity %q (want critical|high|medium|low)", f.minSev)
		}
		minSeverity = sev
	}

	baseline, present, err := filter.LoadBaseline(f.baseline)
	if err != nil {
		return fmt.Errorf("loading baseline: %w", err)
	}
	if !present && cmd.Flags().Changed("baseline") {
		return fmt.Errorf("baseline file not found: %s", f.baseline)
	}

	format, err := report.ParseFormat(f.format)
	if err != nil {
		return err
	}

	cwDir := resolveCrosswalkDir(f.crosswalk, cmd.Flags().Changed("crosswalk"))
	cw, err := crosswalk.Load(cwDir)
	if err != nil {
		return fmt.Errorf("loading crosswalk: %w", err)
	}

	store := cache.Open(f.cachePath)
	var osv *alias.OSVClient
	if !f.offline {
		osv = alias.NewOSVClient()
	}
	correlator := correlate.New(alias.New(store, osv), cw)

	logf := func(format string, args ...any) {
		if f.quiet {
			return
		}
		msg := fmt.Sprintf(format, args...)
		if f.logFormat == "json" {
			b, _ := json.Marshal(struct {
				TS    string `json:"ts"`
				Level string `json:"level"`
				Msg   string `json:"msg"`
			}{time.Now().UTC().Format(time.RFC3339), "info", msg})
			fmt.Fprintln(os.Stderr, string(b))
			return
		}
		fmt.Fprintf(os.Stderr, "[quorum] %s\n", msg)
	}
	logf("target=%s type=%s crosswalk=%d rules (%s) offline=%v", target, tt, cw.Len(), cwDir, f.offline)

	tgt := adapter.Target{Type: tt, Ref: target}
	res, err := orchestrator.Run(context.Background(), tgt, orchestrator.Options{
		Scanners:       splitScanners(f.scanners),
		PerScannerTime: f.timeout,
		Correlator:     correlator,
		Logf:           logf,
	})
	if err != nil {
		return err
	}

	// Post-process: suppress baseline-listed findings and those below the
	// minimum severity, before reporting and gating.
	fr := filter.Apply(res.Merged, minSeverity, baseline)
	res.Merged = fr.Kept
	if fr.SuppressedBaseline > 0 || fr.SuppressedSeverity > 0 {
		logf("filtered: %d suppressed by baseline (%d entries), %d below min-severity %s",
			fr.SuppressedBaseline, baseline.Len(), fr.SuppressedSeverity, minSeverity)
	}

	// Optional advisory enrichment (--advice): attach deterministic remediation
	// templates + OWASP references. Purely presentational — it runs after
	// consensus and gating inputs are fixed, and never mutates correlationKey /
	// fingerprint / confidence / severity. Without --advice the report is
	// byte-identical to before.
	var retriever rag.Retriever
	var adviceMetrics *report.AdviceMetrics
	if f.advice {
		adviceMetrics = &report.AdviceMetrics{Provider: f.adviceProvider}
		kwDir := resolveKnowledgeDir(f.knowledge, cmd.Flags().Changed("knowledge"))
		kb, err := enrich.Load(kwDir)
		if err != nil {
			return fmt.Errorf("loading knowledge pack: %w", err)
		}
		n := kb.Enrich(res.Merged)
		logf("advice: knowledge=%d entries (%s) → %d findings enriched", kb.Len(), kwDir, n)

		// Phase 2 (RAG-as-artifact): retrieve OWASP passages from a digest-pinned
		// corpus and attach them as references. Deterministic and model-free
		// (lexical) by default; semantic (embeddings) only when the corpus ships
		// vectors AND a local endpoint is configured. A tampered corpus fails the
		// digest pin and is refused.
		corpus, err := rag.Load(filepath.Join(kwDir, "owasp"))
		if err != nil {
			return fmt.Errorf("loading OWASP corpus: %w", err)
		}
		if corpus.Len() > 0 {
			mode := "lexical"
			if f.adviceProvider == "local" && corpus.HasEmbeddings() {
				// Embed the query with the SAME model that produced the index, so
				// query and corpus vectors are comparable.
				embedModel := f.adviceEmbedModel
				if corpus.EmbedModel != "" {
					embedModel = corpus.EmbedModel
				}
				retriever = rag.NewSemantic(context.Background(), corpus,
					rag.NewLocalEmbedder(f.adviceEndpoint, embedModel))
				mode = "semantic (" + embedModel + ")"
			} else {
				retriever = rag.NewLexical(corpus)
			}
			rn := rag.AttachReferences(res.Merged, retriever, 3)
			logf("advice(rag): corpus=%d chunks (%s, %s) → %d findings gained OWASP references",
				corpus.Len(), mode, corpus.Digest, rn)
		}
	}

	// Phase 1/3 (opt-in): AI recommendations from a LOCAL (on-host) or REMOTE
	// (external, consented) model. Purely presentational, labeled, and graceful —
	// if the model is unreachable the report simply omits advice and the scan
	// still succeeds. --offline never reaches here for remote (blocked in
	// validation); it does not disable the on-host local provider.
	if f.advice && (f.adviceProvider == "local" || f.adviceProvider == "remote") {
		remote := f.adviceProvider == "remote"
		// Fix (which re-scans a patched file locally) is only offered for the
		// local provider; remote is recommendations-only (no source upload).
		fixMode := f.fix == "suggest" && !remote
		var rescanner advisor.Rescanner
		baseDir := ""
		if fixMode && tt != adapter.TargetImage {
			rescanner = &adapterRescanner{targetType: tt, perScanner: f.timeout}
			baseDir = target
		}
		var grounding func(*model.MergedFinding) string
		if retriever != nil {
			grounding = func(m *model.MergedFinding) string { return rag.GroundingText(retriever, m, 3) }
		}
		var client advisor.Client
		if remote {
			client = advisor.NewRemoteClient(f.adviceEndpoint, f.adviceModel, os.Getenv("QUORUM_ADVICE_API_KEY"))
			logf("advice(ai): provider=REMOTE model=%s endpoint=%s — sending %d findings off-host (egress consented)", f.adviceModel, f.adviceEndpoint, len(res.Merged))
		} else {
			client = advisor.NewLocalClient(f.adviceEndpoint, f.adviceModel)
			logf("advice(ai): provider=local model=%s endpoint=%s fix=%s", f.adviceModel, f.adviceEndpoint, f.fix)
		}
		adv := advisor.New(advisor.Options{
			Client:      client,
			Cache:       cache.Open(f.adviceCache),
			Fix:         fixMode,
			Rescanner:   rescanner,
			BaseDir:     baseDir,
			Logf:        logf,
			MaxFindings: f.adviceMax,
			Provider:    f.adviceProvider,
			Grounding:   grounding,
		})
		st := adv.Enrich(context.Background(), res.Merged)
		if adviceMetrics != nil {
			adviceMetrics.FixProposed = st.FixProposed
			adviceMetrics.FixVerified = st.FixVerified
		}
		logf("advice(ai): %d findings gained an AI recommendation (fixes: %d verified / %d proposed)",
			st.Advised, st.FixVerified, st.FixProposed)
	}

	if err := emit(cmd, res, format, f.output); err != nil {
		return err
	}
	printSummary(res, f.quiet)

	if f.metrics != "" {
		if err := writeMetricsFile(f.metrics, res, adviceMetrics); err != nil {
			return fmt.Errorf("writing metrics: %w", err)
		}
		logf("metrics written to %s", f.metrics)
	}

	if gating {
		if worst := worstSeverity(res); severity.AtLeast(worst, failThreshold) {
			logf("gate: found %s finding >= --fail-on %s → exit 1", worst, failThreshold)
			os.Exit(1)
		}
	}
	return nil
}

func emit(cmd *cobra.Command, res *orchestrator.Result, format report.Format, output string) error {
	var buf bytes.Buffer
	if err := report.Write(&buf, res, format); err != nil {
		return err
	}
	if output == "" {
		_, err := cmd.OutOrStdout().Write(buf.Bytes())
		return err
	}
	// Normalize the operator-supplied path (collapses ./ and ../ segments) and
	// write the report with owner-only perms — it may carry sensitive finding
	// detail and should not be world-readable by default.
	output = filepath.Clean(output)
	if dir := filepath.Dir(output); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	return os.WriteFile(output, buf.Bytes(), 0o600)
}

// writeMetricsFile writes Prometheus text-format metrics to path. Metrics are
// non-sensitive counts, meant to be scraped (0644).
func writeMetricsFile(path string, res *orchestrator.Result, adv *report.AdviceMetrics) error {
	path = filepath.Clean(path)
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	var buf bytes.Buffer
	if err := report.WriteMetrics(&buf, res, adv); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func printSummary(res *orchestrator.Result, quiet bool) {
	if quiet {
		return
	}
	w := os.Stderr
	fmt.Fprintf(w, "\n── quorum summary ───────────────────────────\n")
	for _, r := range res.Runs {
		extra := ""
		if r.Error != "" {
			extra = "  (" + truncate(r.Error, 60) + ")"
		}
		fmt.Fprintf(w, "  %-10s %-12s %3d findings%s\n", r.Name, r.Status, r.Findings, extra)
	}
	bySev := map[model.Severity]int{}
	multi := 0
	for _, m := range res.Merged {
		bySev[m.Severity]++
		if m.DetectionCount > 1 {
			multi++
		}
	}
	fmt.Fprintf(w, "  ----------------------------------------\n")
	fmt.Fprintf(w, "  %d findings after consensus  (%d multi-detected)\n", len(res.Merged), multi)
	fmt.Fprintf(w, "  CRIT %d  HIGH %d  MED %d  LOW %d  INFO %d\n",
		bySev[model.SevCritical], bySev[model.SevHigh], bySev[model.SevMedium],
		bySev[model.SevLow], bySev[model.SevInfo])
	fmt.Fprintf(w, "  elapsed %s\n", res.Duration.Round(time.Millisecond))
	fmt.Fprintf(w, "  note: 0 findings is not proof of safety — see scanner statuses above.\n")
}

func worstSeverity(res *orchestrator.Result) model.Severity {
	worst := model.SevUnknown
	for _, m := range res.Merged {
		if m.Severity.Rank() > worst.Rank() {
			worst = m.Severity
		}
	}
	return worst
}

// bundledCrosswalkDir is where the Docker images ship the default crosswalk.
const bundledCrosswalkDir = "/opt/quorum/crosswalk"

// resolveCrosswalkDir picks the crosswalk directory to load. If the user passed
// --crosswalk explicitly, it is respected verbatim. Otherwise, when the default
// ./crosswalk is absent but the image-bundled /opt/quorum/crosswalk exists, fall
// back to it — so `docker run … scan .` from an arbitrary workdir still gets the
// mappings instead of silently loading 0 rules.
func resolveCrosswalkDir(dir string, changed bool) string {
	if changed {
		return dir
	}
	if isDir(dir) {
		return dir
	}
	if isDir(bundledCrosswalkDir) {
		return bundledCrosswalkDir
	}
	return dir
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// bundledKnowledgeDir is where the Docker images ship the default advisory pack.
const bundledKnowledgeDir = "/opt/quorum/knowledge"

// resolveKnowledgeDir mirrors resolveCrosswalkDir: honor an explicit --knowledge,
// else prefer ./knowledge, else fall back to the image-bundled pack so
// `docker run … scan . --advice` from any workdir still finds the templates.
func resolveKnowledgeDir(dir string, changed bool) string {
	if changed {
		return dir
	}
	if isDir(dir) {
		return dir
	}
	if isDir(bundledKnowledgeDir) {
		return bundledKnowledgeDir
	}
	return dir
}

// defaultMaxTargetBytes bounds the on-disk size of a repo/k8s target. It is a
// coarse guard against pointing quorum at a pathologically large tree (R5); it
// is far above any real repository. Override/disable with QUORUM_MAX_TARGET_BYTES
// (bytes; 0 disables).
const defaultMaxTargetBytes = 20 << 30 // 20 GiB

// checkTargetSize aborts early if a filesystem target exceeds the size cap. The
// walk stops as soon as the cap is crossed, so normal repos pay only a light
// stat pass. Image targets (no local tree) are skipped.
func checkTargetSize(tt adapter.TargetType, target string) error {
	if tt == adapter.TargetImage {
		return nil
	}
	max := int64(defaultMaxTargetBytes)
	if v := strings.TrimSpace(os.Getenv("QUORUM_MAX_TARGET_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid QUORUM_MAX_TARGET_BYTES %q", v)
		}
		max = n
	}
	if max <= 0 {
		return nil // disabled
	}
	info, err := os.Stat(target)
	if err != nil || !info.IsDir() {
		return nil // not a local dir (or unreadable) — let the scanner handle it
	}
	var total int64
	stop := fmt.Errorf("cap exceeded")
	err = filepath.WalkDir(target, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		if d.Type().IsRegular() {
			if fi, e := d.Info(); e == nil {
				total += fi.Size()
				if total > max {
					return stop
				}
			}
		}
		return nil
	})
	if err == stop {
		return fmt.Errorf("target %q exceeds the %d-byte size cap (raise or disable with QUORUM_MAX_TARGET_BYTES)", target, max)
	}
	return nil
}

// validateTargetRef rejects a target that a downstream scanner could parse as a
// CLI flag (argument injection). No real image reference or path starts with
// '-'; a literal path like that must be passed as './-name'.
func validateTargetRef(ref string) error {
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("invalid target %q: must not start with '-' (use %q for a path)", ref, "./"+ref)
	}
	return nil
}

func resolveTargetType(explicit, ref string) (adapter.TargetType, error) {
	switch strings.ToLower(explicit) {
	case "image":
		return adapter.TargetImage, nil
	case "repo", "fs", "dir":
		return adapter.TargetRepo, nil
	case "k8s", "kubernetes", "manifests":
		return adapter.TargetK8s, nil
	case "":
		// infer: an existing path on disk is a repo; otherwise an image ref.
		if _, err := os.Stat(ref); err == nil {
			return adapter.TargetRepo, nil
		}
		return adapter.TargetImage, nil
	default:
		return "", fmt.Errorf("invalid --type %q (want image|repo|k8s)", explicit)
	}
}

func splitScanners(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

func defaultCachePath() string {
	if dir, err := os.UserCacheDir(); err == nil {
		return filepath.Join(dir, "quorum", "aliases.json")
	}
	return ".quorum-cache.json"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
