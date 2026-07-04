package main

import (
	"context"
	"fmt"

	"github.com/quorum-sec/quorum/internal/rag"
	"github.com/spf13/cobra"
)

// newAdviseIndexCmd builds the `advise-index` command: it bakes embeddings into
// the OWASP RAG corpus, turning the default LEXICAL retrieval into SEMANTIC.
// Run it once (with a local embeddings endpoint) to produce a semantic index;
// the content digest is preserved, so the corpus stays pinned.
func newAdviseIndexCmd() *cobra.Command {
	var (
		corpus   string
		out      string
		endpoint string
		model    string
	)
	cmd := &cobra.Command{
		Use:   "advise-index",
		Short: "Embed the OWASP RAG corpus to enable semantic retrieval (Phase 2)",
		Long: "Reads the OWASP corpus, embeds every chunk via a local OpenAI-compatible\n" +
			"embeddings endpoint (e.g. Ollama), and writes it back with per-chunk\n" +
			"vectors. Embeddings are excluded from the content digest, so the pin is\n" +
			"preserved. Once embeddings are present, `scan --advice-provider=local`\n" +
			"automatically uses semantic retrieval instead of lexical.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				out = corpus
			}
			c, err := rag.ReadCorpusFile(corpus)
			if err != nil {
				return fmt.Errorf("reading corpus: %w", err)
			}
			if c.Len() == 0 {
				return fmt.Errorf("corpus %s has no chunks", corpus)
			}
			w := cmd.ErrOrStderr()
			fmt.Fprintf(w, "[quorum] embedding %d chunks via %s (%s)…\n", c.Len(), endpoint, model)
			embedder := rag.NewLocalEmbedder(endpoint, model)
			n, err := rag.Embed(context.Background(), embedder, c)
			if err != nil {
				return fmt.Errorf("embedding corpus: %w", err)
			}
			if err := rag.WriteCorpusFile(out, c); err != nil {
				return fmt.Errorf("writing index: %w", err)
			}
			fmt.Fprintf(w, "[quorum] wrote %s — %d chunks embedded (model=%s, %s)\n", out, n, c.EmbedModel, c.Digest)
			fmt.Fprintf(w, "[quorum] semantic retrieval is now active for `scan --advice --advice-provider local`.\n")
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&corpus, "corpus", "knowledge/owasp/corpus.yaml", "corpus file to embed")
	fl.StringVar(&out, "out", "", "output file (default: overwrite --corpus in place)")
	fl.StringVar(&endpoint, "advice-endpoint", "http://localhost:11434/v1", "OpenAI-compatible embeddings base URL")
	fl.StringVar(&model, "advice-embed-model", "nomic-embed-text", "embedding model id")
	return cmd
}
