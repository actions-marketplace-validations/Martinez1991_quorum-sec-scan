package adapter

import (
	"context"
	"encoding/json"

	"github.com/quorum-sec/quorum/internal/model"
)

func init() { Register(&conftest{}) }

type conftest struct{}

func (conftest) Name() string { return "conftest" }

func (c conftest) Version(ctx context.Context) (string, error) {
	return toolVersion(ctx, "conftest", "--version")
}

func (conftest) Supports(target Target) bool {
	return target.Type == TargetRepo || target.Type == TargetK8s
}

func (conftest) Capabilities() []Capability {
	return []Capability{{Type: model.TypeMisconfig, Targets: []TargetType{TargetRepo, TargetK8s}}}
}

// Run executes conftest against the target. Conftest has NO built-in rules: it
// evaluates YOUR Rego policies (found in ./policy by default, or via
// QUORUM_CONFTEST_ARGS="--policy <dir>"). With no policies it errors and the
// scanner is reported as `error` — that is expected, policy-as-code is opt-in.
func (c conftest) Run(ctx context.Context, target Target) ([]model.Finding, error) {
	args := []string{"test", "--output", "json", "--no-color", "--all-namespaces", target.Ref}
	args = append(args, extraArgs("conftest")...)
	out, err := runCmd(ctx, "conftest", args...)
	if err != nil {
		return nil, err
	}
	ver, _ := c.Version(ctx)
	return c.parse(out, ver)
}

type conftestResult struct {
	Filename string `json:"filename"`
	Failures []struct {
		Msg string `json:"msg"`
	} `json:"failures"`
	Warnings []struct {
		Msg string `json:"msg"`
	} `json:"warnings"`
}

func (c conftest) parse(data []byte, ver string) ([]model.Finding, error) {
	var results []conftestResult
	if err := json.Unmarshal(data, &results); err != nil {
		return nil, err
	}
	var out []model.Finding
	for _, r := range results {
		add := func(msg string, sev model.Severity) {
			out = append(out, model.Finding{
				Type:           model.TypeMisconfig,
				Scanner:        "conftest",
				ScannerVersion: ver,
				RuleID:         "policy", // Rego rules have no stable id; kept isolated
				Severity:       sev,
				Title:          msg,
				Location:       model.Location{File: r.Filename},
			})
		}
		for _, f := range r.Failures {
			add(f.Msg, model.SevHigh)
		}
		for _, w := range r.Warnings {
			add(w.Msg, model.SevMedium)
		}
	}
	return out, nil
}
