package adapter

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/severity"
)

func init() { Register(&tfsec{}) }

type tfsec struct{}

func (tfsec) Name() string { return "tfsec" }

func (t tfsec) Version(ctx context.Context) (string, error) {
	return toolVersion(ctx, "tfsec", "--version")
}

func (tfsec) Supports(target Target) bool {
	return target.Type == TargetRepo || target.Type == TargetK8s
}

func (tfsec) Capabilities() []Capability {
	return []Capability{{Type: model.TypeMisconfig, Targets: []TargetType{TargetRepo, TargetK8s}}}
}

func (t tfsec) Run(ctx context.Context, target Target) ([]model.Finding, error) {
	args := []string{target.Ref, "--format", "json", "--no-color", "--soft-fail"}
	args = append(args, extraArgs("tfsec")...)
	out, err := runCmd(ctx, "tfsec", args...)
	if err != nil {
		return nil, err
	}
	ver, _ := t.Version(ctx)
	return t.parse(out, ver)
}

// avdInLink extracts an AVD id (e.g. AVD-AWS-0089) from a tfsec link so tfsec
// findings correlate directly with Trivy (which speaks AVD natively).
var avdInLink = regexp.MustCompile(`(?i)avd-([a-z]+)-([0-9]+)`)

type tfsecReport struct {
	Results []struct {
		RuleID          string   `json:"rule_id"`
		LongID          string   `json:"long_id"`
		RuleDescription string   `json:"rule_description"`
		Severity        string   `json:"severity"`
		Resource        string   `json:"resource"`
		Description     string   `json:"description"`
		Links           []string `json:"links"`
		Location        struct {
			Filename  string `json:"filename"`
			StartLine int    `json:"start_line"`
			EndLine   int    `json:"end_line"`
		} `json:"location"`
	} `json:"results"`
}

func (t tfsec) parse(data []byte, ver string) ([]model.Finding, error) {
	var rep tfsecReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	var out []model.Finding
	for _, r := range rep.Results {
		ruleID := firstNonEmpty(r.LongID, r.RuleID)
		canonical := ""
		for _, l := range r.Links {
			if m := avdInLink.FindStringSubmatch(l); m != nil {
				canonical = "AVD-" + strings.ToUpper(m[1]) + "-" + m[2]
				break
			}
		}
		out = append(out, model.Finding{
			Type:             model.TypeMisconfig,
			Scanner:          "tfsec",
			ScannerVersion:   ver,
			RuleID:           ruleID,
			CanonicalControl: canonical, // AVD when derivable → correlates with Trivy
			Severity:         severity.FromLabel(r.Severity),
			Title:            firstNonEmpty(r.RuleDescription, ruleID),
			Description:      r.Description,
			Resource:         model.Resource{Address: r.Resource},
			Location: model.Location{
				File:      r.Location.Filename,
				StartLine: r.Location.StartLine,
				EndLine:   r.Location.EndLine,
			},
		})
	}
	return out, nil
}
