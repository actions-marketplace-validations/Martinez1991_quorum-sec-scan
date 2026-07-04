package report

import (
	"encoding/xml"
	"io"

	"github.com/quorum-sec/quorum/internal/orchestrator"
)

// XML mirrors the JSON structure, serialized for legacy/JUnit-like pipelines.

type xmlReport struct {
	XMLName  xml.Name     `xml:"quorumReport"`
	Tool     string       `xml:"tool,attr"`
	Version  string       `xml:"version,attr"`
	Target   xmlTarget    `xml:"target"`
	Scanners []xmlScanner `xml:"scanners>scanner"`
	Findings []xmlFinding `xml:"findings>finding"`
}

type xmlTarget struct {
	Type string `xml:"type,attr"`
	Ref  string `xml:",chardata"`
}

type xmlScanner struct {
	Name     string `xml:"name,attr"`
	Status   string `xml:"status,attr"`
	Version  string `xml:"version,attr,omitempty"`
	Findings int    `xml:"findings,attr"`
	Error    string `xml:"error,attr,omitempty"`
}

type xmlFinding struct {
	Type           string          `xml:"type,attr"`
	Severity       string          `xml:"severity,attr"`
	DetectionCount int             `xml:"detectionCount,attr"`
	Confidence     float64         `xml:"confidence,attr"`
	Unmapped       bool            `xml:"unmapped,attr,omitempty"`
	Fingerprint    string          `xml:"fingerprint,attr"`
	CorrelationKey string          `xml:"correlationKey"`
	Title          string          `xml:"title"`
	DetectedBy     []string        `xml:"detectedBy>scanner"`
	Locations      []xmlLoc        `xml:"locations>location,omitempty"`
	Remediation    *xmlRemediation `xml:"remediation,omitempty"`
	References     *xmlRefs        `xml:"references,omitempty"`
	Advice         *xmlAdvice      `xml:"advice,omitempty"`
}

type xmlAdvice struct {
	Provider       string  `xml:"provider,attr"`
	Model          string  `xml:"model,attr"`
	Label          string  `xml:"label,attr"`
	Recommendation string  `xml:"recommendation,omitempty"`
	Fix            *xmlFix `xml:"fix,omitempty"`
}

type xmlFix struct {
	File     string `xml:"file,attr"`
	Verified bool   `xml:"verified,attr"`
	Content  string `xml:"content,omitempty"`
}

// xmlRefs is a pointer-wrapped list so the <references> element is omitted
// entirely when a finding was not enriched (a bare `parent>child,omitempty`
// still emits an empty wrapper, which would break byte-identical output).
type xmlRefs struct {
	Reference []xmlRef `xml:"reference"`
}

type xmlLoc struct {
	File      string `xml:"file,attr,omitempty"`
	StartLine int    `xml:"startLine,attr,omitempty"`
	EndLine   int    `xml:"endLine,attr,omitempty"`
}

type xmlRemediation struct {
	Source  string `xml:"source,attr"`
	Title   string `xml:"title,omitempty"`
	Summary string `xml:"summary,omitempty"`
	Snippet string `xml:"snippet,omitempty"`
}

type xmlRef struct {
	Title string `xml:"title,attr,omitempty"`
	URL   string `xml:",chardata"`
}

func writeXML(w io.Writer, res *orchestrator.Result) error {
	rep := xmlReport{
		Tool:    "quorum",
		Version: Version,
		Target:  xmlTarget{Type: string(res.Target.Type), Ref: res.Target.Ref},
	}
	for _, r := range res.Runs {
		rep.Scanners = append(rep.Scanners, xmlScanner{
			Name: r.Name, Status: r.Status, Version: r.Version,
			Findings: r.Findings, Error: r.Error,
		})
	}
	for _, m := range res.Merged {
		f := xmlFinding{
			Type:           string(m.Type),
			Severity:       string(m.Severity),
			DetectionCount: m.DetectionCount,
			Confidence:     round2(m.Confidence),
			Unmapped:       m.Unmapped,
			Fingerprint:    m.Fingerprint,
			CorrelationKey: m.CorrelationKey,
			Title:          m.Title,
			DetectedBy:     m.DetectedBy,
		}
		seen := map[string]struct{}{}
		for _, mem := range m.Members {
			if mem.Location.File == "" {
				continue
			}
			if _, ok := seen[mem.Location.File]; ok {
				continue
			}
			seen[mem.Location.File] = struct{}{}
			f.Locations = append(f.Locations, xmlLoc{
				File: mem.Location.File, StartLine: mem.Location.StartLine, EndLine: mem.Location.EndLine,
			})
		}
		if m.Remediation != nil {
			f.Remediation = &xmlRemediation{
				Source:  m.Remediation.Source,
				Title:   m.Remediation.Title,
				Summary: m.Remediation.Summary,
				Snippet: m.Remediation.Snippet,
			}
		}
		if len(m.References) > 0 {
			refs := &xmlRefs{}
			for _, r := range m.References {
				refs.Reference = append(refs.Reference, xmlRef{Title: r.Title, URL: r.URL})
			}
			f.References = refs
		}
		if m.Advice != nil {
			adv := &xmlAdvice{
				Provider:       m.Advice.Provider,
				Model:          m.Advice.Model,
				Label:          m.Advice.Label,
				Recommendation: m.Advice.Recommendation,
			}
			if m.Advice.Fix != nil {
				adv.Fix = &xmlFix{File: m.Advice.Fix.File, Verified: m.Advice.Fix.Verified, Content: m.Advice.Fix.Content}
			}
			f.Advice = adv
		}
		rep.Findings = append(rep.Findings, f)
	}

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
