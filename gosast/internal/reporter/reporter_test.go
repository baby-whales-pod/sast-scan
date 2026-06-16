package reporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

func sampleResult() *finding.ScanResult {
	f1 := finding.Finding{
		RuleID:   "GO-SQL-001",
		Message:  "SQL injection detected",
		Severity: finding.SeverityHigh,
		Language: "go",
		Category: "injection",
		CWE:      []string{"CWE-89"},
		OWASP:    []string{"A03:2021"},
		Location: finding.Location{
			File:      "main.go",
			StartLine: 42,
			StartCol:  5,
			EndLine:   42,
			EndCol:    20,
			Snippet:   "\tdb.Query(userInput)",
		},
	}
	f1.ComputeFingerprint()

	f2 := finding.Finding{
		RuleID:   "GO-CRED-001",
		Message:  "Hardcoded credential",
		Severity: finding.SeverityMedium,
		Language: "go",
		Location: finding.Location{File: "config.go", StartLine: 10},
		Suppressed:     true,
		SuppressReason: "test credential",
	}
	f2.ComputeFingerprint()

	return &finding.ScanResult{
		Version:   "v1.0.0",
		Root:      "/project",
		StartedAt: time.Now(),
		Findings:  []finding.Finding{f1, f2},
		Stats:     finding.ScanStats{FilesScanned: 5, RulesEvaluated: 20, Duration: 2 * time.Second},
	}
}

func TestJSONReporter(t *testing.T) {
	rep, err := ForFormat("json")
	require.NoError(t, err)
	assert.Equal(t, "json", rep.Format())

	var buf bytes.Buffer
	require.NoError(t, rep.Write(&buf, sampleResult()))

	var result finding.ScanResult
	require.NoError(t, json.Unmarshal(buf.Bytes(), &result))
	assert.Len(t, result.Findings, 2)
	assert.Equal(t, "GO-SQL-001", result.Findings[0].RuleID)
}

func TestTextReporter(t *testing.T) {
	rep := &TextReporter{NoColor: true}
	var buf bytes.Buffer
	require.NoError(t, rep.Write(&buf, sampleResult()))

	out := buf.String()
	assert.Contains(t, out, "GO-SQL-001")
	assert.Contains(t, out, "SQL injection detected")
	assert.Contains(t, out, "main.go:42")
	assert.Contains(t, out, "HIGH")
	assert.Contains(t, out, "Suppressed: 1")
}

func TestSARIFReporter(t *testing.T) {
	rep, err := ForFormat("sarif")
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, rep.Write(&buf, sampleResult()))

	out := buf.String()
	assert.Contains(t, out, `"version": "2.1.0"`) // SARIF version field
	assert.Contains(t, out, "GO-SQL-001")
	assert.Contains(t, out, "gosast/v1") // partialFingerprints key
}

func TestJUnitReporter(t *testing.T) {
	rep, err := ForFormat("junit")
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, rep.Write(&buf, sampleResult()))

	out := buf.String()
	assert.Contains(t, out, `<?xml`)
	assert.Contains(t, out, "testsuites")
	assert.Contains(t, out, "GO-SQL-001")
}

func TestUnknownFormat(t *testing.T) {
	_, err := ForFormat("pdf")
	assert.Error(t, err)
}

func TestTextNoFindings(t *testing.T) {
	rep := &TextReporter{NoColor: true}
	result := &finding.ScanResult{Root: "/empty"}
	var buf bytes.Buffer
	require.NoError(t, rep.Write(&buf, result))
	assert.Contains(t, strings.ToLower(buf.String()), "no findings")
}

func TestAllFormats(t *testing.T) {
	for _, fmt := range []string{"json", "sarif", "text", "junit"} {
		t.Run(fmt, func(t *testing.T) {
			rep, err := ForFormat(fmt)
			require.NoError(t, err)

			var buf bytes.Buffer
			err = rep.Write(&buf, sampleResult())
			assert.NoError(t, err)
			assert.NotEmpty(t, buf.String())
		})
	}
}
