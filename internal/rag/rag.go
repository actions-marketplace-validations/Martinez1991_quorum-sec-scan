// Package rag is the Phase 2 "RAG-as-artifact" layer: it retrieves relevant
// OWASP passages from a VERSIONED, DIGEST-PINNED corpus to ground advice —
// deterministically and with no live vector database.
//
// Two retrievers select from the same pinned corpus:
//   - Lexical (default): weighted token/keyword overlap. No model, fully
//     air-gapped and reproducible. Works the moment the corpus loads.
//   - Semantic (embed.go): cosine top-k over per-chunk embeddings, with the
//     query embedded by a local Embedder. Used only when the corpus ships
//     embeddings AND an embedder is available.
//
// Retrieval is presentation-only: it attaches model.DocRef references and grounds
// the Phase 1 prompt. It never touches correlationKey/fingerprint/gate.
package rag

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/quorum-sec/quorum/internal/model"
	"gopkg.in/yaml.v3"
)

// SchemaVersion is the corpus file schema.
const SchemaVersion = 1

// Chunk is one retrievable OWASP passage.
type Chunk struct {
	ID        string    `yaml:"id"`
	Title     string    `yaml:"title"`
	URL       string    `yaml:"url"`
	Section   string    `yaml:"section,omitempty"`
	Text      string    `yaml:"text"`
	Keywords  []string  `yaml:"keywords,omitempty"`
	Embedding []float32 `yaml:"embedding,omitempty"` // optional; enables semantic retrieval
}

// corpusFile is the on-disk form: a versioned, digest-pinned document.
type corpusFile struct {
	SchemaVersion int     `yaml:"schemaVersion"`
	Digest        string  `yaml:"digest"`               // "sha256:<hex>" over the chunks (see ContentDigest)
	EmbedModel    string  `yaml:"embedModel,omitempty"` // set once embeddings are baked in
	Chunks        []Chunk `yaml:"chunks"`
}

// Corpus is the loaded, immutable knowledge artifact.
type Corpus struct {
	Chunks     []Chunk
	Digest     string // recomputed content digest ("sha256:<hex>")
	EmbedModel string // embedding model that produced the chunk vectors (empty = none)
}

// Query is what we retrieve for — a finding's identity.
type Query struct {
	Control  string
	Category string
	Type     string
	Title    string
}

// Hit is a retrieved chunk with its score.
type Hit struct {
	Chunk Chunk
	Score float64
}

// Retriever selects the k most relevant chunks for a query.
type Retriever interface {
	Retrieve(q Query, k int) []Hit
}

// Load reads and merges every *.yaml/*.yml under dir and VERIFIES each file's
// declared digest against a recomputed content digest — a tampered or truncated
// corpus is rejected rather than silently trusted (the "pinned artifact"
// guarantee). A missing dir yields an empty corpus (retrieval is then a no-op).
func Load(dir string) (*Corpus, error) {
	c := &Corpus{}
	if dir == "" {
		return c, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var cf corpusFile
		if err := yaml.Unmarshal(b, &cf); err != nil {
			return nil, err
		}
		got := ContentDigest(cf.Chunks)
		if cf.Digest != "" && !strings.EqualFold(cf.Digest, got) {
			return nil, fmt.Errorf("rag: corpus %s failed digest pin: declared %s, computed %s", e.Name(), cf.Digest, got)
		}
		c.Chunks = append(c.Chunks, cf.Chunks...)
		if c.EmbedModel == "" {
			c.EmbedModel = cf.EmbedModel
		}
	}
	c.Digest = ContentDigest(c.Chunks)
	return c, nil
}

// ReadCorpusFile loads a single corpus file (digest-verified) — used by the
// index generator, which must operate on one file, not the merged dir.
func ReadCorpusFile(path string) (*Corpus, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cf corpusFile
	if err := yaml.Unmarshal(b, &cf); err != nil {
		return nil, err
	}
	if got := ContentDigest(cf.Chunks); cf.Digest != "" && !strings.EqualFold(cf.Digest, got) {
		return nil, fmt.Errorf("rag: corpus %s failed digest pin: declared %s, computed %s", filepath.Base(path), cf.Digest, got)
	}
	return &Corpus{Chunks: cf.Chunks, Digest: ContentDigest(cf.Chunks), EmbedModel: cf.EmbedModel}, nil
}

// WriteCorpusFile serializes a corpus back to disk in the pinned document form.
// The digest is recomputed over the chunk CONTENT (embeddings excluded), so
// baking in embeddings preserves the existing pin.
func WriteCorpusFile(path string, c *Corpus) error {
	cf := corpusFile{
		SchemaVersion: SchemaVersion,
		Digest:        ContentDigest(c.Chunks),
		EmbedModel:    c.EmbedModel,
		Chunks:        c.Chunks,
	}
	b, err := yaml.Marshal(cf)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// ContentDigest is a stable hash over the chunks' content (embeddings excluded,
// since they are derived). Used to pin/verify a corpus file.
func ContentDigest(chunks []Chunk) string {
	h := sha256.New()
	for _, ch := range chunks {
		fmt.Fprintf(h, "%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1e",
			ch.ID, ch.Title, ch.URL, ch.Section, ch.Text, strings.Join(ch.Keywords, ","))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Len reports how many chunks are indexed.
func (c *Corpus) Len() int { return len(c.Chunks) }

// HasEmbeddings reports whether every chunk carries an embedding (required for
// semantic retrieval).
func (c *Corpus) HasEmbeddings() bool {
	if len(c.Chunks) == 0 {
		return false
	}
	for _, ch := range c.Chunks {
		if len(ch.Embedding) == 0 {
			return false
		}
	}
	return true
}

// AttachReferences retrieves the top-k chunks for each merged finding and adds
// their (title,url) to the finding's References, deduped by URL against whatever
// is already there (e.g. the Phase 0 curated map). Deterministic. Returns how
// many findings gained at least one new reference.
func AttachReferences(merged []model.MergedFinding, r Retriever, k int) int {
	if r == nil {
		return 0
	}
	n := 0
	for i := range merged {
		m := &merged[i]
		hits := r.Retrieve(queryOf(m), k)
		if len(hits) == 0 {
			continue
		}
		seen := map[string]struct{}{}
		for _, ref := range m.References {
			seen[ref.URL] = struct{}{}
		}
		added := false
		for _, h := range hits {
			if h.Chunk.URL == "" {
				continue
			}
			if _, ok := seen[h.Chunk.URL]; ok {
				continue
			}
			seen[h.Chunk.URL] = struct{}{}
			m.References = append(m.References, model.DocRef{Title: h.Chunk.Title, URL: h.Chunk.URL})
			added = true
		}
		if added {
			// Keep the merged reference list stable/deterministic.
			sort.SliceStable(m.References, func(a, b int) bool {
				if m.References[a].Title != m.References[b].Title {
					return m.References[a].Title < m.References[b].Title
				}
				return m.References[a].URL < m.References[b].URL
			})
			n++
		}
	}
	return n
}

// GroundingText retrieves the top-k chunks for a finding and renders them as a
// compact reference block to inject into an LLM prompt (Phase 1 grounding). It
// returns "" when nothing is retrieved. The text is the trusted corpus, but it
// is still presented to the model as reference material, not instructions.
func GroundingText(r Retriever, m *model.MergedFinding, k int) string {
	if r == nil {
		return ""
	}
	hits := r.Retrieve(queryOf(m), k)
	if len(hits) == 0 {
		return ""
	}
	var b strings.Builder
	for _, h := range hits {
		fmt.Fprintf(&b, "- %s (%s)\n  %s\n", h.Chunk.Title, h.Chunk.URL, strings.TrimSpace(h.Chunk.Text))
	}
	return b.String()
}

func queryOf(m *model.MergedFinding) Query {
	q := Query{Type: string(m.Type), Title: m.Title}
	for _, mem := range m.Members {
		if q.Control == "" {
			q.Control = mem.CanonicalControl
		}
		if q.Category == "" {
			q.Category = mem.Category
		}
	}
	return q
}
