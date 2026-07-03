package adapter

import (
	"context"
	"encoding/json"

	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/severity"
)

func init() { Register(&terrascan{}) }

type terrascan struct{}

func (terrascan) Name() string { return "terrascan" }

func (t terrascan) Version(ctx context.Context) (string, error) {
	return toolVersion(ctx, "terrascan", "version")
}

func (terrascan) Supports(target Target) bool {
	return target.Type == TargetRepo || target.Type == TargetK8s
}

func (terrascan) Capabilities() []Capability {
	return []Capability{{Type: model.TypeMisconfig, Targets: []TargetType{TargetRepo, TargetK8s}}}
}

func (t terrascan) Run(ctx context.Context, target Target) ([]model.Finding, error) {
	args := []string{"scan", "-d", target.Ref, "-o", "json"}
	if target.Type == TargetK8s {
		args = append(args, "-i", "k8s")
	}
	args = append(args, extraArgs("terrascan")...)
	out, err := runCmd(ctx, "terrascan", args...)
	if err != nil {
		return nil, err
	}
	ver, _ := t.Version(ctx)
	return t.parse(out, ver)
}

type terrascanReport struct {
	Results struct {
		Violations []struct {
			RuleName     string `json:"rule_name"`
			Description  string `json:"description"`
			RuleID       string `json:"rule_id"`
			Severity     string `json:"severity"`
			Category     string `json:"category"`
			ResourceName string `json:"resource_name"`
			ResourceType string `json:"resource_type"`
			File         string `json:"file"`
			Line         int    `json:"line"`
		} `json:"violations"`
	} `json:"results"`
}

func (t terrascan) parse(data []byte, ver string) ([]model.Finding, error) {
	var rep terrascanReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	var out []model.Finding
	for _, v := range rep.Results.Violations {
		addr := v.ResourceType
		if v.ResourceName != "" {
			addr = v.ResourceType + "." + v.ResourceName
		}
		out = append(out, model.Finding{
			Type:           model.TypeMisconfig,
			Scanner:        "terrascan",
			ScannerVersion: ver,
			RuleID:         v.RuleID,
			Severity:       severity.FromLabel(v.Severity),
			Title:          firstNonEmpty(v.RuleName, v.RuleID),
			Description:    v.Description,
			Category:       v.Category,
			Resource:       model.Resource{Address: addr, Kind: v.ResourceType},
			Location:       model.Location{File: v.File, StartLine: v.Line},
		})
	}
	return out, nil
}
