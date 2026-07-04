package rag

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Embedder turns text into a vector. The seam lets the semantic retriever be
// unit-tested without a model.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
	Model() string
}

// LocalEmbedder calls an OpenAI-compatible /embeddings endpoint (Ollama, etc.),
// keeping embeddings ON THE HOST. It is only used at retrieval time to embed the
// query; corpus vectors are precomputed at build time and shipped in the pinned
// artifact.
type LocalEmbedder struct {
	BaseURL string
	ModelID string
	HTTP    *http.Client
}

// NewLocalEmbedder returns an embedder for baseURL (e.g. http://localhost:11434/v1).
func NewLocalEmbedder(baseURL, model string) *LocalEmbedder {
	return &LocalEmbedder{
		BaseURL: strings.TrimRight(baseURL, "/"),
		ModelID: model,
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
}

func (e *LocalEmbedder) Model() string { return e.ModelID }

func (e *LocalEmbedder) Embed(ctx context.Context, text string) ([]float32, error) {
	body, _ := json.Marshal(map[string]any{"model": e.ModelID, "input": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.BaseURL+"/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rag: embeddings endpoint %s", resp.Status)
	}
	var out struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if len(out.Data) == 0 || len(out.Data[0].Embedding) == 0 {
		return nil, fmt.Errorf("rag: empty embedding")
	}
	return out.Data[0].Embedding, nil
}

// Embed fills each chunk's Embedding vector using the embedder and records the
// embedding model on the corpus. It is the build-time step that turns a lexical
// corpus into a semantic one; it does NOT change the content digest (embeddings
// are excluded from ContentDigest), so the pin is preserved. Fails hard on the
// first embed error — a partially-embedded index would silently degrade.
func Embed(ctx context.Context, e Embedder, c *Corpus) (int, error) {
	if e == nil || c == nil {
		return 0, fmt.Errorf("rag: nil embedder or corpus")
	}
	n := 0
	for i := range c.Chunks {
		ch := &c.Chunks[i]
		vec, err := e.Embed(ctx, chunkText(*ch))
		if err != nil {
			return n, fmt.Errorf("rag: embedding chunk %q: %w", ch.ID, err)
		}
		if len(vec) == 0 {
			return n, fmt.Errorf("rag: empty embedding for chunk %q", ch.ID)
		}
		ch.Embedding = vec
		n++
	}
	c.EmbedModel = e.Model()
	return n, nil
}

// chunkText is the text embedded for a chunk (title + body; keywords add signal).
func chunkText(ch Chunk) string {
	parts := []string{ch.Title, ch.Text}
	if len(ch.Keywords) > 0 {
		parts = append(parts, strings.Join(ch.Keywords, " "))
	}
	return strings.Join(parts, "\n")
}

// Semantic retrieves by cosine similarity between the query embedding and the
// corpus's precomputed embeddings. It degrades to nil (caller falls back to
// lexical) if the query cannot be embedded — never failing the scan.
type Semantic struct {
	corpus   *Corpus
	embedder Embedder
	ctx      context.Context
}

// NewSemantic builds a semantic retriever. It is only meaningful when
// corpus.HasEmbeddings() is true and the embedder model matches the corpus.
func NewSemantic(ctx context.Context, c *Corpus, e Embedder) *Semantic {
	return &Semantic{corpus: c, embedder: e, ctx: ctx}
}

// Retrieve embeds the query and returns the top-k chunks by cosine similarity.
func (s *Semantic) Retrieve(q Query, k int) []Hit {
	if s == nil || s.corpus == nil || s.embedder == nil || k <= 0 || !s.corpus.HasEmbeddings() {
		return nil
	}
	qv, err := s.embedder.Embed(s.ctx, queryText(q))
	if err != nil || len(qv) == 0 {
		return nil // graceful: caller may fall back to lexical
	}
	hits := make([]Hit, 0, len(s.corpus.Chunks))
	for _, ch := range s.corpus.Chunks {
		sim := cosine(qv, ch.Embedding)
		if sim > 0 {
			hits = append(hits, Hit{Chunk: ch, Score: sim})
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

func queryText(q Query) string {
	parts := []string{q.Title, q.Category, q.Control, q.Type}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " — ")
}

// cosine returns the cosine similarity of two equal-length vectors (0 if lengths
// differ or either is zero).
func cosine(a, b []float32) float64 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
		na += float64(a[i]) * float64(a[i])
		nb += float64(b[i]) * float64(b[i])
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}
