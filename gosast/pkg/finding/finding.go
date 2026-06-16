// Package finding defines the public data model for GoSAST scan results.
package finding

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
)

// Severity represents the risk level of a security finding.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rank returns a numeric ordering (higher = more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	}
	return 0
}

// IsValid reports whether s is a known severity value.
func (s Severity) IsValid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

// Location describes where in a source file a finding was detected.
type Location struct {
	// File is the path to display (relative to scan root).
	File    string `json:"file"`
	// AbsFile is the absolute path used internally (e.g. for suppression source lookup).
	// It is not serialised to JSON output.
	AbsFile string `json:"-"`

	StartLine int    `json:"start_line"` // 1-based
	StartCol  int    `json:"start_col"`  // 1-based
	EndLine   int    `json:"end_line"`
	EndCol    int    `json:"end_col"`
	Snippet   string `json:"snippet,omitempty"` // single physical line (trimmed)
}

// Finding represents a single security issue detected by the scanner.
type Finding struct {
	RuleID      string            `json:"rule_id"`
	Message     string            `json:"message"`
	Severity    Severity          `json:"severity"`
	Category    string            `json:"category,omitempty"`
	CWE         []string          `json:"cwe,omitempty"`
	OWASP       []string          `json:"owasp,omitempty"`
	Language    string            `json:"language"`
	Location    Location          `json:"location"`
	Fingerprint string            `json:"fingerprint"`
	Metadata    map[string]string `json:"metadata,omitempty"`

	// Remediation guidance to display in reports.
	Remediation string `json:"remediation,omitempty"`

	// Suppression fields (populated by aggregator, not emitted in clean output)
	Suppressed     bool   `json:"suppressed,omitempty"`
	SuppressReason string `json:"suppress_reason,omitempty"`
}

// ComputeFingerprint calculates and sets the finding's fingerprint.
// Format: sha256(rule_id|rel_file|start_line|normalized_snippet)[:16]
// Normalisation strips leading whitespace from the snippet.
func (f *Finding) ComputeFingerprint() {
	normalized := strings.TrimSpace(f.Location.Snippet)
	raw := fmt.Sprintf("%s|%s|%d|%s",
		f.RuleID,
		f.Location.File,
		f.Location.StartLine,
		normalized,
	)
	sum := sha256.Sum256([]byte(raw))
	f.Fingerprint = fmt.Sprintf("%x", sum[:8]) // 16 hex chars
}

// ScanStats holds aggregate metrics for a completed scan.
type ScanStats struct {
	FilesScanned   int           `json:"files_scanned"`
	FilesSkipped   int           `json:"files_skipped"`
	RulesEvaluated int           `json:"rules_evaluated"`
	Duration       time.Duration `json:"duration_ns"`
	ParseErrors    int           `json:"parse_errors"`
}

// ScanResult is the complete output of a GoSAST scan.
type ScanResult struct {
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	Root      string    `json:"root"`
	Findings  []Finding `json:"findings"`
	Stats     ScanStats `json:"stats"`
	Errors    []string  `json:"errors,omitempty"`
}

// ActiveFindings returns only non-suppressed findings.
func (r *ScanResult) ActiveFindings() []Finding {
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if !f.Suppressed {
			out = append(out, f)
		}
	}
	return out
}

// CountBySeverity returns a map of severity → count for active findings.
func (r *ScanResult) CountBySeverity() map[Severity]int {
	m := map[Severity]int{}
	for _, f := range r.Findings {
		if !f.Suppressed {
			m[f.Severity]++
		}
	}
	return m
}

// HasFindingsAtOrAbove reports whether there are active findings at or above sev.
func (r *ScanResult) HasFindingsAtOrAbove(sev Severity) bool {
	for _, f := range r.Findings {
		if !f.Suppressed && f.Severity.Rank() >= sev.Rank() {
			return true
		}
	}
	return false
}
