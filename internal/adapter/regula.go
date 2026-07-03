package adapter

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/severity"
)

func init() { Register(&regula{}) }

type regula struct{}

func (regula) Name() string { return "regula" }

func (r regula) Version(ctx context.Context) (string, error) {
	return toolVersion(ctx, "regula", "version")
}

func (regula) Supports(target Target) bool {
	return target.Type == TargetRepo || target.Type == TargetK8s
}

func (regula) Capabilities() []Capability {
	return []Capability{{Type: model.TypeMisconfig, Targets: []TargetType{TargetRepo, TargetK8s}}}
}

func (r regula) Run(ctx context.Context, target Target) ([]model.Finding, error) {
	args := []string{"run", target.Ref, "--format", "json", "--no-ignore"}
	args = append(args, extraArgs("regula")...)
	out, err := runCmd(ctx, "regula", args...)
	if err != nil {
		return nil, err
	}
	ver, _ := r.Version(ctx)
	return r.parse(out, ver)
}

type regulaReport struct {
	RuleResults []struct {
		RuleID       string `json:"rule_id"`
		RuleName     string `json:"rule_name"`
		RuleSummary  string `json:"rule_summary"`
		RuleMessage  string `json:"rule_message"`
		RuleSeverity string `json:"rule_severity"`
		RuleResult   string `json:"rule_result"` // PASS | FAIL | WAIVED
		ResourceID   string `json:"resource_id"`
		ResourceType string `json:"resource_type"`
		Filepath     string `json:"filepath"`
	} `json:"rule_results"`
}

func (r regula) parse(data []byte, ver string) ([]model.Finding, error) {
	var rep regulaReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	var out []model.Finding
	for _, rr := range rep.RuleResults {
		if rr.RuleResult != "FAIL" {
			continue
		}
		out = append(out, model.Finding{
			Type:           model.TypeMisconfig,
			Scanner:        "regula",
			ScannerVersion: ver,
			RuleID:         rr.RuleID,
			Severity:       regulaSeverity(rr.RuleSeverity),
			Title:          firstNonEmpty(rr.RuleSummary, rr.RuleName, rr.RuleID),
			Description:    rr.RuleMessage,
			Resource:       model.Resource{Address: rr.ResourceID, Kind: rr.ResourceType},
			Location:       model.Location{File: rr.Filepath},
		})
	}
	return out, nil
}

func regulaSeverity(s string) model.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return model.SevCritical
	case "high":
		return model.SevHigh
	case "medium":
		return model.SevMedium
	case "low":
		return model.SevLow
	case "informational", "info":
		return model.SevInfo
	default:
		return severity.FromLabel(s)
	}
}
