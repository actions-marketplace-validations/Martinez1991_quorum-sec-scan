// Package advisor is the Phase 1 opt-in AI advisory layer: it asks a LOCAL
// language model (an OpenAI-compatible endpoint such as Ollama) for a
// natural-language recommendation and — only under --fix — a suggested patch
// that must survive a verify-the-fix re-scan before it is shown.
//
// Hard guarantees (see docs/21):
//   - Presentation-only: never mutates CorrelationKey/Fingerprint/Confidence/
//     severity or the gate. It writes model.MergedFinding.Advice and nothing else.
//   - Local-first: the model runs on the host; no source leaves the machine.
//   - Graceful: any model/HTTP failure degrades to "no advice"; the scan never
//     fails because of the advisor.
//   - Labeled: every attachment carries Label = "AI-generated, advisory only".
//   - Anti prompt-injection: finding content is passed as clearly delimited
//     UNTRUSTED DATA and the system prompt forbids treating it as instructions.
//   - Reproducible: temperature=0 + a fingerprint-keyed on-disk cache, so a
//     given finding + model yields a stable recommendation.
package advisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/quorum-sec/quorum/internal/cache"
	"github.com/quorum-sec/quorum/internal/model"
)

// Label is stamped on every AI-produced attachment.
const Label = "AI-generated, advisory only"

// promptVersion is part of the cache key; bump it when the prompt changes so
// stale cached advice is not reused for a new prompt.
const promptVersion = "p1"

// Rescanner re-runs a single scanner over a directory and returns raw findings.
// It is the seam the verify-the-fix loop uses; the real implementation wraps the
// adapter registry, tests use a fake.
type Rescanner interface {
	Rescan(ctx context.Context, scanner, dir string) ([]model.Finding, error)
}

// Advisor enriches merged findings with AI advice. Zero value is unusable; use
// New.
type Advisor struct {
	client      Client
	cache       *cache.Store // may be nil (no caching)
	fix         bool         // --fix=suggest
	rescan      Rescanner    // may be nil → fix loop disabled
	baseDir     string       // original scan target dir (for the re-scan base)
	logf        func(string, ...any)
	maxFindings int // safety cap on how many findings to send to the model (0 = no cap)
	grounding   func(*model.MergedFinding) string
	provider    string // "local" | "remote" — labels advice + salts the cache key

	// verify-the-fix counters for the current Enrich run (observability).
	fixProposed int
	fixVerified int
}

// Stats summarizes an Enrich run for telemetry.
type Stats struct {
	Advised     int // findings that gained an AI recommendation
	FixProposed int // fixes the model proposed (before verification)
	FixVerified int // proposed fixes that passed the verify-the-fix re-scan
}

// Options configures a new Advisor.
type Options struct {
	Client      Client
	Cache       *cache.Store
	Fix         bool
	Rescanner   Rescanner
	BaseDir     string
	Logf        func(string, ...any)
	MaxFindings int
	// Provider labels the advice ("local"/"remote") and salts the cache key so a
	// local and a remote answer for the same finding+model never collide. Empty
	// defaults to "local".
	Provider string
	// Grounding, if set, returns reference material (e.g. retrieved OWASP
	// passages) to inject into the recommendation prompt (Phase 2 RAG). The
	// advisor stays decoupled from the retriever behind this callback.
	Grounding func(*model.MergedFinding) string
}

// New builds an Advisor. Client is required; everything else is optional.
func New(o Options) *Advisor {
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	provider := o.Provider
	if provider == "" {
		provider = "local"
	}
	return &Advisor{
		client:      o.Client,
		cache:       o.Cache,
		fix:         o.Fix,
		rescan:      o.Rescanner,
		baseDir:     o.BaseDir,
		logf:        logf,
		maxFindings: o.MaxFindings,
		grounding:   o.Grounding,
		provider:    provider,
	}
}

// Enrich attaches AI advice to each merged finding in place and returns run
// stats. It NEVER returns an error that should fail a scan: on the first
// connectivity failure it logs once and stops (degrade to no advice).
func (a *Advisor) Enrich(ctx context.Context, merged []model.MergedFinding) Stats {
	if a == nil || a.client == nil {
		return Stats{}
	}
	a.fixProposed, a.fixVerified = 0, 0
	n := 0
	for i := range merged {
		if a.maxFindings > 0 && n >= a.maxFindings {
			a.logf("advice: reached --advice cap of %d findings; skipping the rest", a.maxFindings)
			break
		}
		adv, fatal := a.adviseOne(ctx, &merged[i])
		if fatal != nil {
			// Connectivity/endpoint failure: stop hammering, degrade gracefully.
			a.logf("advice: local model unavailable (%v) — continuing without AI advice", fatal)
			break
		}
		if adv != nil {
			merged[i].Advice = adv
			n++
		}
	}
	return Stats{Advised: n, FixProposed: a.fixProposed, FixVerified: a.fixVerified}
}

// adviseOne returns the advice for one finding. The second return is a FATAL
// (connectivity) error signalling Enrich to stop; a per-finding soft failure
// returns (nil, nil) so the loop continues.
func (a *Advisor) adviseOne(ctx context.Context, m *model.MergedFinding) (*model.Advice, error) {
	key := a.cacheKey(m.Fingerprint)
	if a.cache != nil {
		if v, ok := a.cache.Get(key); ok {
			var adv model.Advice
			if json.Unmarshal([]byte(v), &adv) == nil {
				return &adv, nil
			}
		}
	}

	user := recommendUser(m)
	if a.grounding != nil {
		if g := a.grounding(m); g != "" {
			user += "<CONTEXT source=\"OWASP corpus, reference material only\">\n" + g + "</CONTEXT>\n"
		}
	}
	rec, err := a.client.Complete(ctx, recommendSystem, user)
	if err != nil {
		return nil, err // treat as fatal for the run (degrade)
	}
	rec = clampText(rec, 4000)
	if rec == "" {
		return nil, nil
	}
	adv := &model.Advice{
		Recommendation: rec,
		Provider:       a.provider,
		Model:          a.client.Model(),
		Label:          Label,
	}

	// Optional suggested fix (only under --fix, only for file-scoped IaC/K8s/
	// image findings, and only if it survives the verify-the-fix re-scan).
	if a.fix {
		if fix := a.suggestFix(ctx, m); fix != nil {
			adv.Fix = fix
		}
	}

	if a.cache != nil {
		if b, err := json.Marshal(adv); err == nil {
			a.cache.Put(key, string(b))
		}
	}
	return adv, nil
}

func (a *Advisor) cacheKey(fingerprint string) string {
	sum := sha256.Sum256([]byte(promptVersion + "|" + a.provider + "|" + a.client.Model() + "|" + fingerprint))
	return "advice:" + hex.EncodeToString(sum[:])
}

// clampText trims and caps model output defensively (bounds report size and
// blunts a runaway generation).
func clampText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
