// Package enrich attaches a curated, deterministic advisory layer — a
// remediation template and OWASP references — to already-correlated findings.
//
// It is strictly PRESENTATION: it runs after consensus, only when the operator
// passes --advice, and it never touches CorrelationKey/Fingerprint/Confidence
// or the gate decision. There is no AI here (Phase 0): every attachment comes
// from a versioned YAML knowledge pack, matched by the finding's own canonical
// control / rule id / category / type. On a miss, nothing is attached (same
// "never guess a match" rule as the crosswalk).
package enrich

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/quorum-sec/quorum/internal/model"
	"gopkg.in/yaml.v3"
)

// SchemaVersion is the knowledge-pack file schema.
const SchemaVersion = 1

// document is the versioned knowledge file: `schemaVersion` + `entries`.
type document struct {
	SchemaVersion int     `yaml:"schemaVersion"`
	Entries       []Entry `yaml:"entries"`
}

// Entry is one advisory record. It matches a finding on ANY of the listed keys
// (canonicalControl / ruleId / category / type) and, on a match, contributes a
// remediation (optional) and references (optional).
type Entry struct {
	Match       Match          `yaml:"match"`
	Remediation *Remediation   `yaml:"remediation"`
	References  []model.DocRef `yaml:"references"`
}

// Match lists the keys under which an entry is indexed. Control/rule ids and
// types are compared case-insensitively; category likewise.
type Match struct {
	CanonicalControl []string `yaml:"canonicalControl"`
	RuleID           []string `yaml:"ruleId"`
	Category         []string `yaml:"category"`
	Type             []string `yaml:"type"`
}

// Remediation is the YAML form of a fix template (mirrors model.Remediation
// minus Source, which is always "template" here).
type Remediation struct {
	Title   string `yaml:"title"`
	Summary string `yaml:"summary"`
	Snippet string `yaml:"snippet"`
}

// KB is the loaded, indexed knowledge pack.
type KB struct {
	byControl  map[string][]int
	byRule     map[string][]int
	byCategory map[string][]int
	byType     map[string][]int
	entries    []Entry
}

// New returns an empty KB (every finding stays un-enriched).
func New() *KB {
	return &KB{
		byControl:  map[string][]int{},
		byRule:     map[string][]int{},
		byCategory: map[string][]int{},
		byType:     map[string][]int{},
	}
}

// Load reads every *.yaml/*.yml file under dir and merges them. A missing dir
// is not an error — enrichment simply attaches nothing.
func Load(dir string) (*KB, error) {
	kb := New()
	if dir == "" {
		return kb, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return kb, nil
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
		var doc document
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return nil, err
		}
		kb.add(doc.Entries)
	}
	return kb, nil
}

func (k *KB) add(entries []Entry) {
	for _, e := range entries {
		idx := len(k.entries)
		k.entries = append(k.entries, e)
		for _, c := range e.Match.CanonicalControl {
			k.byControl[norm(c)] = append(k.byControl[norm(c)], idx)
		}
		for _, r := range e.Match.RuleID {
			k.byRule[norm(r)] = append(k.byRule[norm(r)], idx)
		}
		for _, c := range e.Match.Category {
			k.byCategory[norm(c)] = append(k.byCategory[norm(c)], idx)
		}
		for _, t := range e.Match.Type {
			k.byType[norm(t)] = append(k.byType[norm(t)], idx)
		}
	}
}

// Len reports how many entries are indexed.
func (k *KB) Len() int { return len(k.entries) }

// Enrich attaches remediation + references to each merged finding in place and
// returns how many findings gained at least one attachment. It is a no-op on an
// empty KB. Deterministic: same input + same KB → same output.
func (k *KB) Enrich(merged []model.MergedFinding) int {
	enriched := 0
	for i := range merged {
		if k.enrichOne(&merged[i]) {
			enriched++
		}
	}
	return enriched
}

func (k *KB) enrichOne(m *model.MergedFinding) bool {
	control, category, ruleID := representative(m)

	// Collect matching entry indices in priority order: control > rule > category
	// > type. Remediation is taken from the first matched entry (in that order)
	// that carries one; references are the union across every matched entry.
	var ordered []int
	ordered = append(ordered, k.byControl[norm(control)]...)
	ordered = append(ordered, k.byRule[norm(ruleID)]...)
	ordered = append(ordered, k.byCategory[norm(category)]...)
	ordered = append(ordered, k.byType[norm(string(m.Type))]...)
	if len(ordered) == 0 {
		return false
	}

	changed := false
	// Remediation: first matched entry that has one wins.
	for _, idx := range ordered {
		e := k.entries[idx]
		if e.Remediation != nil && (e.Remediation.Title != "" || e.Remediation.Summary != "" || e.Remediation.Snippet != "") {
			m.Remediation = &model.Remediation{
				Title:   e.Remediation.Title,
				Summary: e.Remediation.Summary,
				Snippet: e.Remediation.Snippet,
				Source:  "template",
			}
			changed = true
			break
		}
	}

	// References: union across all matched entries, deduped by URL, stably sorted.
	seen := map[string]struct{}{}
	var refs []model.DocRef
	for _, idx := range ordered {
		for _, r := range k.entries[idx].References {
			if r.URL == "" {
				continue
			}
			if _, ok := seen[r.URL]; ok {
				continue
			}
			seen[r.URL] = struct{}{}
			refs = append(refs, r)
		}
	}
	if len(refs) > 0 {
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].Title != refs[j].Title {
				return refs[i].Title < refs[j].Title
			}
			return refs[i].URL < refs[j].URL
		})
		m.References = refs
		changed = true
	}
	return changed
}

// representative pulls the control / category / rule id to key on from a merged
// finding's members. Members of a MISCONFIG/K8S merge share a canonical control
// (that is why they merged), so the first non-empty value is representative.
func representative(m *model.MergedFinding) (control, category, ruleID string) {
	for _, mem := range m.Members {
		if control == "" {
			control = mem.CanonicalControl
		}
		if category == "" {
			category = mem.Category
		}
		if ruleID == "" {
			ruleID = mem.RuleID
		}
	}
	return control, category, ruleID
}

func norm(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
