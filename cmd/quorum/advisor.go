package main

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/quorum-sec/quorum/internal/adapter"
	"github.com/quorum-sec/quorum/internal/model"
)

// adapterRescanner is the real advisor.Rescanner: it re-runs one registered
// scanner over a directory via the adapter registry, so the verify-the-fix loop
// can check whether a proposed patch removed the finding. It reuses the original
// scan's target type (fixes are scoped to repo/k8s targets).
type adapterRescanner struct {
	targetType adapter.TargetType
	perScanner time.Duration
}

func (r *adapterRescanner) Rescan(ctx context.Context, scanner, dir string) ([]model.Finding, error) {
	a, ok := adapter.Get(scanner)
	if !ok {
		return nil, nil // unknown scanner → cannot verify; caller drops the fix
	}
	rc, cancel := context.WithTimeout(ctx, r.perScanner)
	defer cancel()
	return a.Run(rc, adapter.Target{Type: r.targetType, Ref: dir})
}

// defaultAdviceCachePath mirrors defaultCachePath but for the AI advice cache,
// so repeated CI runs reuse a finding's recommendation instead of re-querying
// the model (reproducibility + speed).
func defaultAdviceCachePath() string {
	if dir, err := os.UserCacheDir(); err == nil {
		return filepath.Join(dir, "quorum", "advice.json")
	}
	return ".quorum-advice.json"
}
