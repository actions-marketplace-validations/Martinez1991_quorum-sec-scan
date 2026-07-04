// Package evals is a small, deterministic evaluation harness for the advisory
// layer. It measures — without a heavy model — how well the deterministic paths
// perform on a fixed set of finding cases: remediation coverage (Phase 0) and
// OWASP reference relevance (Phase 2), plus the verify-the-fix success rate. It
// exists so quality can be asserted in CI before promoting any advisory default.
package evals

import (
	"github.com/quorum-sec/quorum/internal/enrich"
	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/rag"
)

// Case is one deterministic evaluation input with its expectations.
type Case struct {
	Name          string
	Control       string
	Category      string
	Type          model.FindingType
	Title         string
	WantRemedy    bool   // expect a Phase 0 remediation template
	WantRefSubstr string // an OWASP URL substring expected among the references
}

// Report aggregates a deterministic eval run.
type Report struct {
	Total       int
	RemedyWant  int // cases that expected a remediation
	RemedyHit   int // ...that got one
	RefWant     int // cases that expected a specific reference
	RefHit      int // ...whose expected reference was attached
	AnyRefTotal int // cases that got at least one reference
}

// RemedyCoverage is the fraction of remediation-expecting cases that got one.
func (r Report) RemedyCoverage() float64 { return ratio(r.RemedyHit, r.RemedyWant) }

// RefRelevance is the fraction of reference-expecting cases that got the expected ref.
func (r Report) RefRelevance() float64 { return ratio(r.RefHit, r.RefWant) }

func ratio(a, b int) float64 {
	if b == 0 {
		return 1
	}
	return float64(a) / float64(b)
}

// RunDeterministic runs the deterministic advisory paths (Phase 0 enrich + Phase
// 2 retrieval) over the cases and scores them. kb and r come from the real
// bundled pack/corpus.
func RunDeterministic(kb *enrich.KB, r rag.Retriever, cases []Case) Report {
	rep := Report{Total: len(cases)}
	merged := make([]model.MergedFinding, len(cases))
	for i, c := range cases {
		merged[i] = model.MergedFinding{
			Type:  c.Type,
			Title: c.Title,
			Members: []model.Finding{{
				Type: c.Type, CanonicalControl: c.Control, Category: c.Category,
			}},
		}
	}
	kb.Enrich(merged)
	if r != nil {
		rag.AttachReferences(merged, r, 3)
	}
	for i, c := range cases {
		m := merged[i]
		if c.WantRemedy {
			rep.RemedyWant++
			if m.Remediation != nil {
				rep.RemedyHit++
			}
		}
		if len(m.References) > 0 {
			rep.AnyRefTotal++
		}
		if c.WantRefSubstr != "" {
			rep.RefWant++
			if hasRef(m.References, c.WantRefSubstr) {
				rep.RefHit++
			}
		}
	}
	return rep
}

func hasRef(refs []model.DocRef, substr string) bool {
	for _, ref := range refs {
		if containsFold(ref.URL, substr) {
			return true
		}
	}
	return false
}

func containsFold(s, sub string) bool {
	// small, allocation-free case-sensitive contains is enough here (URLs are
	// canonical); kept as a helper for readability/future tweaks.
	return len(sub) == 0 || indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
