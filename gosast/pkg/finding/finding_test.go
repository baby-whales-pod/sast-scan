package finding

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSeverityRank(t *testing.T) {
	assert.Greater(t, SeverityCritical.Rank(), SeverityHigh.Rank())
	assert.Greater(t, SeverityHigh.Rank(), SeverityMedium.Rank())
	assert.Greater(t, SeverityMedium.Rank(), SeverityLow.Rank())
	assert.Greater(t, SeverityLow.Rank(), SeverityInfo.Rank())
	assert.Greater(t, SeverityInfo.Rank(), Severity("").Rank())
}

func TestSeverityIsValid(t *testing.T) {
	for _, s := range []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical} {
		assert.True(t, s.IsValid(), "expected %q to be valid", s)
	}
	assert.False(t, Severity("extreme").IsValid())
	assert.False(t, Severity("").IsValid())
}

func TestComputeFingerprint(t *testing.T) {
	f := Finding{
		RuleID:   "INJ-SQL-001",
		Language: "go",
		Location: Location{File: "main.go", StartLine: 42, Snippet: "  db.Query(userInput)"},
	}
	f.ComputeFingerprint()

	// Fingerprint is 16 hex chars (8 bytes)
	assert.Len(t, f.Fingerprint, 16)

	// Same data → same fingerprint
	f2 := f
	f2.ComputeFingerprint()
	assert.Equal(t, f.Fingerprint, f2.Fingerprint)

	// Leading whitespace is normalised: snippet "  db.Query..." == "db.Query..."
	f3 := Finding{
		RuleID:   "INJ-SQL-001",
		Language: "go",
		Location: Location{File: "main.go", StartLine: 42, Snippet: "db.Query(userInput)"},
	}
	f3.ComputeFingerprint()
	assert.Equal(t, f.Fingerprint, f3.Fingerprint)

	// Different line → different fingerprint
	f4 := f
	f4.Location.StartLine = 43
	f4.ComputeFingerprint()
	assert.NotEqual(t, f.Fingerprint, f4.Fingerprint)
}

func TestScanResultJSONRoundTrip(t *testing.T) {
	r := ScanResult{
		Version: "v1.0.0",
		Root:    "/project",
		Findings: []Finding{
			{RuleID: "SQL-001", Severity: SeverityHigh, Language: "go",
				Location: Location{File: "main.go", StartLine: 10}},
		},
		Stats: ScanStats{FilesScanned: 1, RulesEvaluated: 5},
	}

	b, err := json.Marshal(r)
	require.NoError(t, err)

	var r2 ScanResult
	require.NoError(t, json.Unmarshal(b, &r2))
	assert.Equal(t, r.Version, r2.Version)
	assert.Len(t, r2.Findings, 1)
}

func TestActiveFindings(t *testing.T) {
	r := ScanResult{
		Findings: []Finding{
			{RuleID: "A"},
			{RuleID: "B", Suppressed: true},
			{RuleID: "C"},
		},
	}
	active := r.ActiveFindings()
	assert.Len(t, active, 2)
	assert.Equal(t, "A", active[0].RuleID)
	assert.Equal(t, "C", active[1].RuleID)
}

func TestHasFindingsAtOrAbove(t *testing.T) {
	r := ScanResult{
		Findings: []Finding{
			{Severity: SeverityMedium},
			{Severity: SeverityHigh, Suppressed: true}, // suppressed, doesn't count
		},
	}
	assert.True(t, r.HasFindingsAtOrAbove(SeverityMedium))
	assert.True(t, r.HasFindingsAtOrAbove(SeverityLow))
	assert.False(t, r.HasFindingsAtOrAbove(SeverityHigh))
	assert.False(t, r.HasFindingsAtOrAbove(SeverityCritical))
}

func TestCountBySeverity(t *testing.T) {
	r := ScanResult{
		Findings: []Finding{
			{Severity: SeverityHigh},
			{Severity: SeverityHigh},
			{Severity: SeverityMedium},
			{Severity: SeverityHigh, Suppressed: true},
		},
	}
	counts := r.CountBySeverity()
	assert.Equal(t, 2, counts[SeverityHigh])
	assert.Equal(t, 1, counts[SeverityMedium])
	assert.Equal(t, 0, counts[SeverityLow])
}
