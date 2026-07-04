package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/quorum-sec/quorum/internal/adapter"
	"github.com/quorum-sec/quorum/internal/model"
	"github.com/quorum-sec/quorum/internal/orchestrator"
)

func sampleResult() *orchestrator.Result {
	return &orchestrator.Result{
		Target: adapter.Target{Type: adapter.TargetRepo, Ref: "."},
		Runs: []orchestrator.ScannerRun{
			{Name: "trivy", Status: "ran", Findings: 1, Version: "0.55.0"},
			{Name: "checkov", Status: "ran", Findings: 1, Version: "3.2"},
		},
		Merged: []model.MergedFinding{{
			CorrelationKey: "MISCONFIG|main.tf|aws_s3_bucket.data|AVD-AWS-0086",
			Type:           model.TypeMisconfig,
			Title:          "S3 bucket without public-access block",
			Severity:       model.SevHigh,
			DetectedBy:     []string{"checkov", "trivy"},
			DetectionCount: 2,
			Confidence:     0.81,
			Fingerprint:    "abc123",
			Members: []model.Finding{
				{Scanner: "trivy", CanonicalControl: "AVD-AWS-0086", Location: model.Location{File: "main.tf", StartLine: 1, EndLine: 3}},
				{Scanner: "checkov", RuleID: "CKV_AWS_53", Location: model.Location{File: "main.tf", StartLine: 1}},
			},
		}},
	}
}

func TestSARIFOutput(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sampleResult(), FormatSARIF); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("SARIF is not valid JSON: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"sarif-schema-2.1.0", "AVD-AWS-0086", "quorum/v1", "abc123",
		"detectionCount", "\"level\": \"error\"",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("SARIF missing %q", want)
		}
	}
}

func TestJSONOutput(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sampleResult(), FormatJSON); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Summary struct {
			TotalFindings int `json:"totalFindings"`
			MultiDetected int `json:"multiDetected"`
		} `json:"summary"`
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.TotalFindings != 1 || doc.Summary.MultiDetected != 1 {
		t.Errorf("summary = %+v", doc.Summary)
	}
	if len(doc.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(doc.Findings))
	}
}

func TestXMLOutput(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sampleResult(), FormatXML); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.HasPrefix(out, "<?xml") {
		t.Error("missing XML header")
	}
	for _, want := range []string{"quorumReport", "detectionCount=\"2\"", "AVD-AWS-0086"} {
		if !strings.Contains(out, want) {
			t.Errorf("XML missing %q", want)
		}
	}
}

// Without enrichment, no advisory keys leak into any format (the
// "byte-identical without --advice" guarantee at the serialization layer).
func TestNoAdvisoryWithoutEnrichment(t *testing.T) {
	for _, f := range []Format{FormatSARIF, FormatJSON, FormatXML} {
		var buf bytes.Buffer
		if err := Write(&buf, sampleResult(), f); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		for _, forbidden := range []string{"remediation", "references", "helpUri", "advice", "AI-generated"} {
			if strings.Contains(out, forbidden) {
				t.Errorf("format %v leaked %q without enrichment", f, forbidden)
			}
		}
	}
}

// When a finding carries enrichment, each format surfaces it.
func TestAdvisorySurfacesWhenPresent(t *testing.T) {
	res := sampleResult()
	res.Merged[0].Remediation = &model.Remediation{
		Title: "Block public access", Summary: "Enable the public access block", Source: "template",
	}
	res.Merged[0].References = []model.DocRef{
		{Title: "OWASP A01", URL: "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"},
	}

	var sarif bytes.Buffer
	if err := Write(&sarif, res, FormatSARIF); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"helpUri", "remediation", "\"source\": \"template\"", "owasp.org"} {
		if !strings.Contains(sarif.String(), want) {
			t.Errorf("SARIF missing enriched %q", want)
		}
	}

	var xmlBuf bytes.Buffer
	if err := Write(&xmlBuf, res, FormatXML); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(xmlBuf.String(), "<remediation") || !strings.Contains(xmlBuf.String(), "<reference") {
		t.Errorf("XML missing enriched remediation/reference: %s", xmlBuf.String())
	}
}

// AI advice, when present, surfaces in each format and stays labeled.
func TestAIAdviceSurfaces(t *testing.T) {
	res := sampleResult()
	res.Merged[0].Advice = &model.Advice{
		Recommendation: "Enable SSE on the bucket.",
		Provider:       "local",
		Model:          "qwen2.5-coder:7b",
		Label:          "AI-generated, advisory only",
		Fix:            &model.Fix{File: "main.tf", Content: "good hcl", Verified: true},
	}
	var sarif, xmlBuf bytes.Buffer
	if err := Write(&sarif, res, FormatSARIF); err != nil {
		t.Fatal(err)
	}
	if err := Write(&xmlBuf, res, FormatXML); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"advice", "AI-generated, advisory only", "qwen2.5-coder"} {
		if !strings.Contains(sarif.String(), want) {
			t.Errorf("SARIF missing advice %q", want)
		}
	}
	if !strings.Contains(xmlBuf.String(), "<advice") || !strings.Contains(xmlBuf.String(), "verified=\"true\"") {
		t.Errorf("XML missing advice/fix: %s", xmlBuf.String())
	}
}

func TestParseFormat(t *testing.T) {
	for _, f := range []string{"sarif", "json", "xml", "SARIF"} {
		if _, err := ParseFormat(f); err != nil {
			t.Errorf("ParseFormat(%q): %v", f, err)
		}
	}
	if _, err := ParseFormat("pdf"); err == nil {
		t.Error("pdf should be rejected")
	}
}
