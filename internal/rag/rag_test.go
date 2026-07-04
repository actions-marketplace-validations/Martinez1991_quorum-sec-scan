package rag

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quorum-sec/quorum/internal/model"
)

const corpusDir = "../../knowledge/owasp"

func find(control, category, title string) model.MergedFinding {
	return model.MergedFinding{
		Type:    model.TypeMisconfig,
		Title:   title,
		Members: []model.Finding{{CanonicalControl: control, Category: category}},
	}
}

func TestLoadRealCorpusAndDigest(t *testing.T) {
	c, err := Load(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Len() == 0 {
		t.Fatal("corpus loaded 0 chunks")
	}
	// Digest is stable and self-consistent.
	if c.Digest != ContentDigest(c.Chunks) {
		t.Error("reported digest does not match recomputed")
	}
}

func TestCorpusDigestPinRejectsTamper(t *testing.T) {
	dir := t.TempDir()
	// A file whose declared digest does not match its content must be refused.
	bad := `schemaVersion: 1
digest: "sha256:deadbeef"
chunks:
  - id: x
    title: T
    url: https://example.com
    text: hello
`
	if err := os.WriteFile(filepath.Join(dir, "c.yaml"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("expected a digest-pin error on tampered corpus")
	}
}

func TestLexicalRelevance(t *testing.T) {
	c, err := Load(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	r := NewLexical(c)

	// An encryption finding should surface the cryptographic-failures page first.
	hits := r.Retrieve(queryOf(ptr(find("AVD-AWS-0088", "encryption", "S3 bucket without encryption at rest"))), 3)
	if len(hits) == 0 || !strings.Contains(hits[0].Chunk.URL, "Cryptographic_Failures") {
		t.Fatalf("encryption query top hit = %+v", hits)
	}

	// A k8s finding should surface the Kubernetes cheat sheet.
	k := r.Retrieve(queryOf(ptr(model.MergedFinding{
		Type:    model.TypeK8sPosture,
		Title:   "privileged container running as root",
		Members: []model.Finding{{CanonicalControl: "C-0057", Category: "k8s"}},
	})), 3)
	if !containsURL(k, "Kubernetes_Security_Cheat_Sheet") {
		t.Errorf("k8s query missing kubernetes cheat sheet: %+v", k)
	}
}

func TestLexicalDeterministic(t *testing.T) {
	c, _ := Load(corpusDir)
	r := NewLexical(c)
	q := queryOf(ptr(find("AVD-AWS-0057", "iam", "IAM policy with wildcard actions")))
	a := r.Retrieve(q, 3)
	b := r.Retrieve(q, 3)
	if len(a) != len(b) {
		t.Fatalf("nondeterministic length %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Chunk.ID != b[i].Chunk.ID {
			t.Fatalf("nondeterministic order at %d: %s vs %s", i, a[i].Chunk.ID, b[i].Chunk.ID)
		}
	}
}

func TestAttachReferencesDedup(t *testing.T) {
	c, _ := Load(corpusDir)
	r := NewLexical(c)
	m := find("AVD-AWS-0088", "encryption", "S3 without encryption")
	m.References = []model.DocRef{{Title: "OWASP Top 10 A02:2021 — Cryptographic Failures", URL: "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"}}
	merged := []model.MergedFinding{m}
	AttachReferences(merged, r, 3)
	// The pre-existing crypto URL must appear exactly once.
	count := 0
	for _, ref := range merged[0].References {
		if ref.URL == "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected the crypto ref deduped to 1, got %d", count)
	}
}

// --- semantic path (synthetic embeddings, fake embedder) ---

type fakeEmbedder struct {
	vec []float32
	err error
}

func (f fakeEmbedder) Embed(_ context.Context, _ string) ([]float32, error) { return f.vec, f.err }
func (f fakeEmbedder) Model() string                                        { return "fake-embed" }

func TestSemanticCosineTopK(t *testing.T) {
	c := &Corpus{Chunks: []Chunk{
		{ID: "a", Title: "A", URL: "https://a", Embedding: []float32{1, 0, 0}},
		{ID: "b", Title: "B", URL: "https://b", Embedding: []float32{0, 1, 0}},
	}}
	// Query vector points at chunk B.
	s := NewSemantic(context.Background(), c, fakeEmbedder{vec: []float32{0, 1, 0}})
	hits := s.Retrieve(Query{Title: "x"}, 1)
	if len(hits) != 1 || hits[0].Chunk.ID != "b" {
		t.Fatalf("semantic top hit = %+v", hits)
	}
}

func TestSemanticGracefulOnEmbedError(t *testing.T) {
	c := &Corpus{Chunks: []Chunk{{ID: "a", Embedding: []float32{1}}}}
	s := NewSemantic(context.Background(), c, fakeEmbedder{err: fmt.Errorf("down")})
	if hits := s.Retrieve(Query{Title: "x"}, 1); hits != nil {
		t.Error("expected nil hits when the embedder errors (graceful fallback)")
	}
}

func TestGroundingTextRendersRefs(t *testing.T) {
	c, _ := Load(corpusDir)
	r := NewLexical(c)
	g := GroundingText(r, ptr(find("AVD-AWS-0088", "encryption", "S3 without encryption")), 2)
	if !strings.Contains(g, "owasp.org") || !strings.Contains(g, "Cryptographic") {
		t.Errorf("grounding text missing expected content:\n%s", g)
	}
}

func ptr(m model.MergedFinding) *model.MergedFinding { return &m }

func containsURL(hits []Hit, substr string) bool {
	for _, h := range hits {
		if strings.Contains(h.Chunk.URL, substr) {
			return true
		}
	}
	return false
}
