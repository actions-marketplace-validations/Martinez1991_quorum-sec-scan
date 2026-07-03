package adapter

import (
	"context"
	"encoding/json"

	"github.com/quorum-sec/quorum/internal/model"
)

func init() { Register(&polaris{}) }

type polaris struct{}

func (polaris) Name() string { return "polaris" }

func (p polaris) Version(ctx context.Context) (string, error) {
	return toolVersion(ctx, "polaris", "version")
}

func (polaris) Supports(target Target) bool {
	return target.Type == TargetK8s || target.Type == TargetRepo
}

func (polaris) Capabilities() []Capability {
	return []Capability{{Type: model.TypeK8sPosture, Targets: []TargetType{TargetK8s}}}
}

func (p polaris) Run(ctx context.Context, target Target) ([]model.Finding, error) {
	args := []string{"audit", "--audit-path", target.Ref, "--format", "json"}
	args = append(args, extraArgs("polaris")...)
	out, err := runCmd(ctx, "polaris", args...)
	if err != nil {
		return nil, err
	}
	ver, _ := p.Version(ctx)
	return p.parse(out, ver)
}

// polarisCheck is one check result. success=false is a finding.
type polarisCheck struct {
	ID       string `json:"id"`
	Message  string `json:"message"`
	Success  bool   `json:"success"`
	Severity string `json:"severity"` // "danger" | "warning"
	Category string `json:"category"`
}

type polarisReport struct {
	Results []struct {
		Name      string                  `json:"Name"`
		Namespace string                  `json:"Namespace"`
		Kind      string                  `json:"Kind"`
		Results   map[string]polarisCheck `json:"Results"`
		PodResult struct {
			Results          map[string]polarisCheck `json:"Results"`
			ContainerResults []struct {
				Name    string                  `json:"Name"`
				Results map[string]polarisCheck `json:"Results"`
			} `json:"ContainerResults"`
		} `json:"PodResult"`
	} `json:"Results"`
}

func (p polaris) parse(data []byte, ver string) ([]model.Finding, error) {
	var rep polarisReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	var out []model.Finding
	for _, r := range rep.Results {
		res := model.Resource{Kind: r.Kind, Name: r.Name, Namespace: r.Namespace}
		emit := func(checks map[string]polarisCheck, container string) {
			for _, c := range checks {
				if c.Success {
					continue
				}
				f := model.Finding{
					Type:           model.TypeK8sPosture,
					Scanner:        "polaris",
					ScannerVersion: ver,
					RuleID:         c.ID,
					Severity:       polarisSeverity(c.Severity),
					Title:          firstNonEmpty(c.Message, c.ID),
					Category:       c.Category,
					Resource:       res,
				}
				f.Resource.Address = container // container name, if any
				out = append(out, f)
			}
		}
		emit(r.Results, "")
		emit(r.PodResult.Results, "")
		for _, cr := range r.PodResult.ContainerResults {
			emit(cr.Results, cr.Name)
		}
	}
	return out, nil
}

// polarisSeverity maps Polaris's danger/warning to the canonical scale.
func polarisSeverity(s string) model.Severity {
	switch s {
	case "danger", "error":
		return model.SevHigh
	case "warning":
		return model.SevMedium
	default:
		return model.SevLow
	}
}
