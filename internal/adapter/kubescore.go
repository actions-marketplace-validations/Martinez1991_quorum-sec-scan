package adapter

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/quorum-sec/quorum/internal/model"
)

func init() { Register(&kubeScore{}) }

type kubeScore struct{}

func (kubeScore) Name() string { return "kube-score" }

func (k kubeScore) Version(ctx context.Context) (string, error) {
	return toolVersion(ctx, "kube-score", "version")
}

func (kubeScore) Supports(target Target) bool { return target.Type == TargetK8s }

func (kubeScore) Capabilities() []Capability {
	return []Capability{{Type: model.TypeK8sPosture, Targets: []TargetType{TargetK8s}}}
}

func (k kubeScore) Run(ctx context.Context, target Target) ([]model.Finding, error) {
	// kube-score scores individual manifest files, not a directory, so collect
	// the YAML files under the target first.
	files, err := manifestFiles(target.Ref)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil // nothing to score
	}
	args := []string{"score", "--output-format", "json"}
	args = append(args, extraArgs("kube-score")...)
	args = append(args, files...)
	out, err := runCmd(ctx, "kube-score", args...)
	if err != nil {
		return nil, err
	}
	ver, _ := k.Version(ctx)
	return k.parse(out, ver)
}

// manifestFiles returns the *.yaml/*.yml files under ref (or ref itself if it is
// a file), so kube-score has explicit inputs.
func manifestFiles(ref string) ([]string, error) {
	info, err := os.Stat(ref)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{ref}, nil
	}
	var files []string
	err = filepath.WalkDir(ref, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			switch strings.ToLower(filepath.Ext(path)) {
			case ".yaml", ".yml":
				files = append(files, path)
			}
		}
		return nil
	})
	return files, err
}

type kubeScoreObject struct {
	ObjectName string `json:"object_name"`
	TypeMeta   struct {
		Kind string `json:"kind"`
	} `json:"type_meta"`
	ObjectMeta struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"object_meta"`
	Checks []struct {
		Check struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"check"`
		Grade    int  `json:"grade"`
		Skipped  bool `json:"skipped"`
		Comments []struct {
			Summary string `json:"summary"`
		} `json:"comments"`
	} `json:"checks"`
}

func (k kubeScore) parse(data []byte, ver string) ([]model.Finding, error) {
	var objs []kubeScoreObject
	if err := json.Unmarshal(data, &objs); err != nil {
		return nil, err
	}
	var out []model.Finding
	for _, o := range objs {
		res := model.Resource{Kind: o.TypeMeta.Kind, Name: o.ObjectMeta.Name, Namespace: o.ObjectMeta.Namespace}
		for _, c := range o.Checks {
			// kube-score grades 1..10 (10 = ok); comments carry no severity, so
			// a failing check is grade < 10 and severity is derived from the grade.
			if c.Skipped || c.Grade >= 10 {
				continue
			}
			summary := ""
			if len(c.Comments) > 0 {
				summary = c.Comments[0].Summary
			}
			out = append(out, model.Finding{
				Type:           model.TypeK8sPosture,
				Scanner:        "kube-score",
				ScannerVersion: ver,
				RuleID:         c.Check.ID,
				Severity:       kubeScoreSeverity(c.Grade),
				Title:          firstNonEmpty(c.Check.Name, summary, c.Check.ID),
				Description:    summary,
				Resource:       res,
			})
		}
	}
	return out, nil
}

// kubeScoreSeverity maps a kube-score grade (1 worst .. 10 ok) to the canonical
// scale: kube-score emits CRITICAL≈1 and WARNING≈5.
func kubeScoreSeverity(grade int) model.Severity {
	switch {
	case grade <= 3:
		return model.SevHigh
	case grade <= 7:
		return model.SevMedium
	default:
		return model.SevLow
	}
}
