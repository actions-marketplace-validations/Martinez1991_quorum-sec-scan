package rag

import (
	"sort"
	"strings"
)

// Lexical is a deterministic keyword retriever over the corpus. It needs no
// model, so it is fully air-gapped and reproducible — the same query + corpus
// always yields the same ranked hits.
type Lexical struct {
	corpus *Corpus
}

// NewLexical builds a lexical retriever over a corpus.
func NewLexical(c *Corpus) *Lexical { return &Lexical{corpus: c} }

// Retrieve returns up to k chunks scored by weighted term overlap. Keyword
// matches weigh most (curated signal), then title, then body text. Chunks with
// zero score are dropped; ties break by chunk ID for stability.
func (l *Lexical) Retrieve(q Query, k int) []Hit {
	if l == nil || l.corpus == nil || len(l.corpus.Chunks) == 0 || k <= 0 {
		return nil
	}
	terms := queryTerms(q)
	if len(terms) == 0 {
		return nil
	}
	hits := make([]Hit, 0, len(l.corpus.Chunks))
	for _, ch := range l.corpus.Chunks {
		kw := toSet(ch.Keywords)
		title := toSet(tokenize(ch.Title))
		body := toSet(tokenize(ch.Text))
		var score float64
		for _, t := range terms {
			switch {
			case has(kw, t):
				score += 3
			case has(title, t):
				score += 2
			case has(body, t):
				score += 1
			}
		}
		if score > 0 {
			hits = append(hits, Hit{Chunk: ch, Score: score})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].Chunk.ID < hits[j].Chunk.ID
	})
	if len(hits) > k {
		hits = hits[:k]
	}
	return hits
}

// queryTerms builds the retrieval terms from a finding: the raw control and
// category as whole tokens (strong signals) plus tokenized title/category/type.
func queryTerms(q Query) []string {
	set := map[string]struct{}{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			set[s] = struct{}{}
		}
	}
	add(q.Control)
	add(q.Category)
	for _, t := range tokenize(q.Title) {
		add(t)
	}
	for _, t := range tokenize(q.Category) {
		add(t)
	}
	for _, t := range tokenize(q.Type) {
		add(t)
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out) // deterministic term order
	return out
}

var stop = map[string]struct{}{
	"the": {}, "and": {}, "for": {}, "with": {}, "not": {}, "without": {},
	"should": {}, "must": {}, "from": {}, "that": {}, "this": {}, "are": {},
	"has": {}, "have": {}, "use": {}, "using": {}, "your": {}, "you": {},
}

// tokenize lowercases and splits on non-alphanumerics, dropping stopwords and
// tokens shorter than 3 chars.
func tokenize(s string) []string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if len(f) < 3 {
			continue
		}
		if _, ok := stop[f]; ok {
			continue
		}
		out = append(out, f)
	}
	return out
}

func toSet(items []string) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, it := range items {
		m[strings.ToLower(strings.TrimSpace(it))] = struct{}{}
	}
	return m
}

func has(set map[string]struct{}, key string) bool {
	_, ok := set[key]
	return ok
}
