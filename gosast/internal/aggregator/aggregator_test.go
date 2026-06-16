package aggregator

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

func sendFindings(ch chan<- finding.Finding, findings ...finding.Finding) {
	for _, f := range findings {
		ch <- f
	}
	close(ch)
}

func TestDeduplication(t *testing.T) {
	agg := New(Options{})

	f1 := finding.Finding{RuleID: "SQL-001", Severity: finding.SeverityHigh, Location: finding.Location{File: "a.go", StartLine: 10, Snippet: "db.Query(x)"}}
	f1.ComputeFingerprint()
	f2 := f1 // exact duplicate (same fingerprint)
	f3 := finding.Finding{RuleID: "SQL-001", Severity: finding.SeverityHigh, Location: finding.Location{File: "a.go", StartLine: 20, Snippet: "db.Query(y)"}}
	f3.ComputeFingerprint()

	in := make(chan finding.Finding, 3)
	sendFindings(in, f1, f2, f3)

	result, err := agg.Consume(context.Background(), in)
	require.NoError(t, err)
	assert.Len(t, result.Findings, 2)
}

func TestSameLine(t *testing.T) {
	source := map[string][]byte{
		"main.go": []byte("package main\n\nfunc f() {\n\tdb.Query(x) // gosast:ignore GO-SQL-001\n}\n"),
	}
	agg := New(Options{
		SourceProvider: func(p string) ([]byte, bool) {
			s, ok := source[p]
			return s, ok
		},
	})

	f := finding.Finding{
		RuleID:   "GO-SQL-001",
		Severity: finding.SeverityHigh,
		Location: finding.Location{File: "main.go", StartLine: 4, Snippet: "\tdb.Query(x)"},
	}
	f.ComputeFingerprint()

	in := make(chan finding.Finding, 1)
	sendFindings(in, f)

	result, err := agg.Consume(context.Background(), in)
	require.NoError(t, err)
	require.Len(t, result.Findings, 1)
	assert.True(t, result.Findings[0].Suppressed)
	assert.Contains(t, result.Findings[0].SuppressReason, "GO-SQL-001")
}

func TestPrecedingLineSuppression(t *testing.T) {
	source := map[string][]byte{
		"app.py": []byte("def f():\n    # gosast:ignore\n    cursor.execute(sql)\n"),
	}
	agg := New(Options{
		SourceProvider: func(p string) ([]byte, bool) {
			s, ok := source[p]
			return s, ok
		},
	})

	f := finding.Finding{
		RuleID:   "PY-SQL-001",
		Severity: finding.SeverityHigh,
		Location: finding.Location{File: "app.py", StartLine: 3, Snippet: "    cursor.execute(sql)"},
	}
	f.ComputeFingerprint()

	in := make(chan finding.Finding, 1)
	sendFindings(in, f)

	result, err := agg.Consume(context.Background(), in)
	require.NoError(t, err)
	assert.True(t, result.Findings[0].Suppressed, "preceding line annotation should suppress finding")
}

func TestNoSuppressionMatch(t *testing.T) {
	source := map[string][]byte{
		"main.go": []byte("package main\n\nfunc f() {\n\tdb.Query(x)\n}\n"),
	}
	agg := New(Options{
		SourceProvider: func(p string) ([]byte, bool) {
			s, ok := source[p]
			return s, ok
		},
	})

	f := finding.Finding{
		RuleID:   "GO-SQL-001",
		Severity: finding.SeverityHigh,
		Location: finding.Location{File: "main.go", StartLine: 4, Snippet: "\tdb.Query(x)"},
	}
	f.ComputeFingerprint()

	in := make(chan finding.Finding, 1)
	sendFindings(in, f)

	result, err := agg.Consume(context.Background(), in)
	require.NoError(t, err)
	assert.False(t, result.Findings[0].Suppressed)
}

func TestSpecificRuleSuppression(t *testing.T) {
	source := map[string][]byte{
		"main.go": []byte("package main\n\nfunc f() {\n\tdb.Query(x) // gosast:ignore[OTHER-001]\n}\n"),
	}
	agg := New(Options{
		SourceProvider: func(p string) ([]byte, bool) {
			s, ok := source[p]
			return s, ok
		},
	})

	f := finding.Finding{
		RuleID:   "GO-SQL-001",
		Severity: finding.SeverityHigh,
		Location: finding.Location{File: "main.go", StartLine: 4},
	}
	f.ComputeFingerprint()

	in := make(chan finding.Finding, 1)
	sendFindings(in, f)

	result, err := agg.Consume(context.Background(), in)
	require.NoError(t, err)
	assert.False(t, result.Findings[0].Suppressed, "annotation for different rule should not suppress")
}

func TestContextCancellation(t *testing.T) {
	agg := New(Options{})
	in := make(chan finding.Finding) // never sends

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := agg.Consume(ctx, in)
	assert.Error(t, err)
	assert.NotNil(t, result)
}

func TestHasSuppression(t *testing.T) {
	tests := []struct {
		line   string
		tag    string
		ruleID string
		want   bool
	}{
		{"// gosast:ignore", "gosast:ignore", "ANY", true},
		{"// gosast:ignore GO-SQL-001", "gosast:ignore", "GO-SQL-001", true},
		{"// gosast:ignore[GO-SQL-001,PY-001]", "gosast:ignore", "PY-001", true},
		{"// gosast:ignore[OTHER]", "gosast:ignore", "GO-SQL-001", false},
		{"# gosast:ignore", "gosast:ignore", "ANY", true},
		{"no annotation here", "gosast:ignore", "ANY", false},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			assert.Equal(t, tt.want, hasSuppression(tt.line, tt.tag, tt.ruleID))
		})
	}
}
