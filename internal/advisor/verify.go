package advisor

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/quorum-sec/quorum/internal/model"
)

// suggestFix asks the model for a corrected file and returns it ONLY if it
// passes the verify-the-fix loop. Any failure (not fixable, unreadable file,
// model error, still-present finding, unparseable result) yields nil — we never
// show an unverified fix.
func (a *Advisor) suggestFix(ctx context.Context, m *model.MergedFinding) *model.Fix {
	if a.rescan == nil || a.baseDir == "" {
		return nil
	}
	scanner, relFile, ok := fixableMember(m)
	if !ok {
		return nil
	}
	orig, err := os.ReadFile(filepath.Join(a.baseDir, relFile))
	if err != nil {
		return nil
	}
	proposed, err := a.client.Complete(ctx, fixSystem, fixUser(m, relFile, string(orig)))
	if err != nil {
		return nil // soft-fail the fix; recommendation still stands
	}
	proposed = stripFences(proposed)
	if proposed == "" || proposed == string(orig) {
		return nil
	}
	a.fixProposed++
	if !a.verifyFix(ctx, m, scanner, relFile, []byte(proposed)) {
		a.logf("advice: proposed fix for %s did not pass verify-the-fix; dropping", control(m))
		return nil
	}
	a.fixVerified++
	return &model.Fix{File: relFile, Content: proposed, Verified: true}
}

// verifyFix writes the proposed file into an isolated temp dir, re-scans it with
// the SAME scanner, and returns true only if the finding's control/rule is gone
// AND the scanner parsed the file (no error). Isolating a single file keeps this
// cheap; a fix that breaks parsing (or relies on cross-file context) simply
// fails to verify and is dropped — safe by construction.
func (a *Advisor) verifyFix(ctx context.Context, m *model.MergedFinding, scanner, relFile string, content []byte) bool {
	dir, err := os.MkdirTemp("", "quorum-fix-*")
	if err != nil {
		return false
	}
	defer os.RemoveAll(dir)

	dst := filepath.Join(dir, filepath.Base(relFile))
	if err := os.WriteFile(dst, content, 0o600); err != nil {
		return false
	}
	found, err := a.rescan.Rescan(ctx, scanner, dir)
	if err != nil {
		return false // scanner errored → treat as "did not parse"
	}
	ctrl, rule := control(m), ruleOf(m)
	for _, f := range found {
		if ctrl != "" && strings.EqualFold(f.CanonicalControl, ctrl) {
			return false // same control still present
		}
		if rule != "" && strings.EqualFold(f.RuleID, rule) {
			return false
		}
	}
	return true
}

// fixableMember returns the scanner + relative file for a fix, if the finding is
// in scope: file-backed IaC or K8s posture. VULN/SCA and image hardening are
// deliberately excluded (a dependency bump or an image has no single file to
// deterministically patch).
func fixableMember(m *model.MergedFinding) (scanner, relFile string, ok bool) {
	if m.Type != model.TypeMisconfig && m.Type != model.TypeK8sPosture {
		return "", "", false
	}
	for _, mem := range m.Members {
		if mem.Location.File != "" && mem.Scanner != "" {
			return mem.Scanner, mem.Location.File, true
		}
	}
	return "", "", false
}

// stripFences removes a leading/trailing ``` code fence if the model added one
// despite being told not to.
func stripFences(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(strings.TrimRight(s, "\n"), "```")
	return strings.TrimSpace(s)
}

// --- shared representative helpers over a merged finding's members ---

func control(m *model.MergedFinding) string {
	for _, mem := range m.Members {
		if mem.CanonicalControl != "" {
			return mem.CanonicalControl
		}
	}
	return ""
}

func category(m *model.MergedFinding) string {
	for _, mem := range m.Members {
		if mem.Category != "" {
			return mem.Category
		}
	}
	return ""
}

func ruleOf(m *model.MergedFinding) string {
	for _, mem := range m.Members {
		if mem.RuleID != "" {
			return mem.RuleID
		}
	}
	return ""
}

func fileOf(m *model.MergedFinding) string {
	for _, mem := range m.Members {
		if mem.Location.File != "" {
			return mem.Location.File
		}
	}
	return ""
}
