package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/owenrumney/go-sarif/v2/sarif"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

type sarifReporter struct{}

func (r *sarifReporter) Format() string { return "sarif" }

func (r *sarifReporter) Write(w io.Writer, result *finding.ScanResult) error {
	doc, err := sarif.New(sarif.Version210)
	if err != nil {
		return fmt.Errorf("sarif: init: %w", err)
	}

	run := sarif.NewRunWithInformationURI("gosast", "https://github.com/baby-whales-pod/sast-scan")
	doc.AddRun(run)

	// Emit one reportingDescriptor per unique rule (S5: include remediation as help/fullDescription).
	rulesSeen := make(map[string]bool)
	for _, f := range result.Findings {
		if rulesSeen[f.RuleID] {
			continue
		}
		rulesSeen[f.RuleID] = true

		rd := run.AddRule(f.RuleID).
			WithName(f.RuleID).
			WithShortDescription(sarif.NewMultiformatMessageString(f.Message))

		// Emit remediation guidance so SARIF viewers (GitHub, VS Code) can surface it.
		if f.Remediation != "" {
			rd.WithFullDescription(sarif.NewMultiformatMessageString(f.Remediation)).
				WithHelp(sarif.NewMultiformatMessageString(f.Remediation))
		}

		// Add CWE/OWASP as property tags
		var tags []string
		tags = append(tags, f.CWE...)
		tags = append(tags, f.OWASP...)
		if len(tags) > 0 {
			rd.WithProperties(sarif.Properties{"tags": tags})
		}
	}

	// Emit one result per active finding
	for i := range result.Findings {
		f := &result.Findings[i]
		if f.Suppressed {
			continue
		}

		region := sarif.NewRegion().
			WithStartLine(f.Location.StartLine).
			WithStartColumn(f.Location.StartCol).
			WithEndLine(f.Location.EndLine).
			WithEndColumn(f.Location.EndCol)

		if f.Location.Snippet != "" {
			region.WithSnippet(sarif.NewArtifactContent().WithText(strings.TrimSpace(f.Location.Snippet)))
		}

		physLoc := sarif.NewPhysicalLocation().
			WithArtifactLocation(sarif.NewSimpleArtifactLocation(f.Location.File)).
			WithRegion(region)

		loc := sarif.NewLocation().WithPhysicalLocation(physLoc)

		res := run.CreateResultForRule(f.RuleID).
			WithLevel(sarifLevel(f.Severity)).
			WithMessage(sarif.NewTextMessage(f.Message))
		res.AddLocation(loc)

		if f.Fingerprint != "" {
			res.WithPartialFingerPrints(map[string]interface{}{
				"gosast/v1": f.Fingerprint,
			})
		}
	}

	if err := doc.PrettyWrite(w); err != nil {
		return fmt.Errorf("sarif: write: %w", err)
	}
	return nil
}

func sarifLevel(sev finding.Severity) string {
	switch sev {
	case finding.SeverityCritical, finding.SeverityHigh:
		return "error"
	case finding.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
