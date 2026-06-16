package reporter

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

type TextReporter struct {
	NoColor bool
}

func (r *TextReporter) Format() string { return "text" }

func (r *TextReporter) Write(w io.Writer, result *finding.ScanResult) error {
	// Sort findings by severity (desc), then file, then line
	sorted := make([]finding.Finding, len(result.Findings))
	copy(sorted, result.Findings)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Severity.Rank() != sorted[j].Severity.Rank() {
			return sorted[i].Severity.Rank() > sorted[j].Severity.Rank()
		}
		if sorted[i].Location.File != sorted[j].Location.File {
			return sorted[i].Location.File < sorted[j].Location.File
		}
		return sorted[i].Location.StartLine < sorted[j].Location.StartLine
	})

	fmt.Fprintf(w, "\n%s\n", r.bold("GoSAST Scan Report"))
	fmt.Fprintf(w, "Root:         %s\n", result.Root)
	fmt.Fprintf(w, "Started:      %s\n", result.StartedAt.Format(time.RFC3339))
	fmt.Fprintf(w, "Duration:     %s\n", result.Stats.Duration.Round(time.Millisecond))
	fmt.Fprintf(w, "Files scanned: %d\n", result.Stats.FilesScanned)
	fmt.Fprintf(w, "Rules used:   %d\n", result.Stats.RulesEvaluated)

	active := result.ActiveFindings()
	if len(active) == 0 && len(result.Findings) == 0 {
		fmt.Fprintf(w, "\n%s No findings detected.\n\n", r.color("✓", "green"))
		return nil
	}

	for _, f := range sorted {
		if f.Suppressed {
			continue
		}
		r.printFinding(w, f)
	}

	// Summary
	counts := result.CountBySeverity()
	suppressed := len(result.Findings) - len(active)

	fmt.Fprintf(w, "\n%s\n", r.bold("─── Summary ───────────────────────────────────"))
	for _, sev := range []finding.Severity{
		finding.SeverityCritical,
		finding.SeverityHigh,
		finding.SeverityMedium,
		finding.SeverityLow,
		finding.SeverityInfo,
	} {
		if n := counts[sev]; n > 0 {
			fmt.Fprintf(w, "  %s %s: %d\n",
				r.severityDot(sev),
				strings.ToUpper(string(sev)),
				n,
			)
		}
	}
	if suppressed > 0 {
		fmt.Fprintf(w, "  ○ Suppressed: %d\n", suppressed)
	}
	fmt.Fprintf(w, "\nTotal active: %d\n\n", len(active))
	return nil
}

func (r *TextReporter) printFinding(w io.Writer, f finding.Finding) {
	label := fmt.Sprintf("[%s]", strings.ToUpper(string(f.Severity)))
	fmt.Fprintf(w, "\n%s %s %s\n",
		r.severityColor(label, f.Severity),
		r.bold(f.RuleID),
		f.Message,
	)
	fmt.Fprintf(w, "  %s:%d:%d\n", f.Location.File, f.Location.StartLine, f.Location.StartCol)
	if len(f.CWE) > 0 {
		fmt.Fprintf(w, "  CWE: %s\n", strings.Join(f.CWE, ", "))
	}
	if len(f.OWASP) > 0 {
		fmt.Fprintf(w, "  OWASP: %s\n", strings.Join(f.OWASP, ", "))
	}
	if f.Location.Snippet != "" {
		fmt.Fprintf(w, "  │ %s\n", strings.TrimSpace(f.Location.Snippet))
	}
	fmt.Fprintf(w, "  Fingerprint: %s\n", f.Fingerprint)
}

func (r *TextReporter) bold(s string) string {
	if r.NoColor {
		return s
	}
	return "\033[1m" + s + "\033[0m"
}

func (r *TextReporter) color(s, col string) string {
	if r.NoColor {
		return s
	}
	codes := map[string]string{
		"green": "\033[32m",
		"red":   "\033[31m",
	}
	if code, ok := codes[col]; ok {
		return code + s + "\033[0m"
	}
	return s
}

func (r *TextReporter) severityColor(s string, sev finding.Severity) string {
	if r.NoColor {
		return s
	}
	colMap := map[finding.Severity]string{
		finding.SeverityCritical: "\033[35m",
		finding.SeverityHigh:     "\033[31m",
		finding.SeverityMedium:   "\033[33m",
		finding.SeverityLow:      "\033[36m",
		finding.SeverityInfo:     "\033[37m",
	}
	if code, ok := colMap[sev]; ok {
		return code + s + "\033[0m"
	}
	return s
}

func (r *TextReporter) severityDot(sev finding.Severity) string {
	return r.severityColor("●", sev)
}
