package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/internal/parser"
	"github.com/baby-whales-pod/sast-scan/internal/resolver"
	"github.com/baby-whales-pod/sast-scan/internal/rules"
	"github.com/baby-whales-pod/sast-scan/pkg/config"
	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

func makeRule(t *testing.T, id, regex string, lang detector.Language) rules.Rule {
	t.Helper()
	yaml := `
rules:
  - id: ` + id + `
    message: "Test finding"
    severity: high
    languages: [` + string(lang) + `]
    patterns:
      - kind: regex
        regex: '` + regex + `'
`
	loaded, err := rules.LoadBytes([]byte(yaml))
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	return loaded[0]
}

func makeParsedUnit(t *testing.T, dir, name string, content string, lang detector.Language) *parser.ParsedUnit {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0600))
	info, _ := os.Stat(p)
	unit := resolver.FileUnit{Path: p, RelPath: name, Size: info.Size(), Language: string(lang)}

	pp := parser.NewPool()
	pu, err := pp.Parse(context.Background(), unit, lang)
	require.NoError(t, err)
	return pu
}

func TestPatternAnalyzerFinds(t *testing.T) {
	dir := t.TempDir()
	pu := makeParsedUnit(t, dir, "main.go",
		"package main\n\nfunc foo() {\n\tdb.Query(userInput)\n}\n",
		detector.Go,
	)

	rule := makeRule(t, "GO-SQL-001", `db\.Query\(`, detector.Go)
	reg := rules.NewRegistry([]rules.Rule{rule}, nil, nil)
	analyzer := NewPatternAnalyzer(detector.Go, zap.NewNop())

	findings, err := analyzer.Analyze(context.Background(), pu, reg.For(detector.Go))
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Equal(t, "GO-SQL-001", findings[0].RuleID)
	assert.Equal(t, 4, findings[0].Location.StartLine)
	assert.Equal(t, finding.SeverityHigh, findings[0].Severity)
	assert.NotEmpty(t, findings[0].Fingerprint)
}

func TestPatternAnalyzerNoMatch(t *testing.T) {
	dir := t.TempDir()
	pu := makeParsedUnit(t, dir, "safe.go",
		"package main\n\nfunc foo() {\n\tfmt.Println(\"safe\")\n}\n",
		detector.Go,
	)

	rule := makeRule(t, "GO-SQL-001", `db\.Query\(`, detector.Go)
	reg := rules.NewRegistry([]rules.Rule{rule}, nil, nil)
	analyzer := NewPatternAnalyzer(detector.Go, zap.NewNop())

	findings, err := analyzer.Analyze(context.Background(), pu, reg.For(detector.Go))
	require.NoError(t, err)
	assert.Empty(t, findings)
}

func TestPatternAnalyzerNegativePattern(t *testing.T) {
	dir := t.TempDir()
	content := `package main

const password = "example_password_placeholder"
`
	pu := makeParsedUnit(t, dir, "config.go", content, detector.Go)

	yaml := `
rules:
  - id: CRED-001
    message: "hardcoded cred"
    severity: critical
    languages: [go]
    patterns:
      - kind: regex
        regex: 'password\s*=\s*"[^"]+'
        pattern_not: '(?i)(placeholder|example|changeme)'
`
	loaded, err := rules.LoadBytes([]byte(yaml))
	require.NoError(t, err)
	reg := rules.NewRegistry(loaded, nil, nil)
	analyzer := NewPatternAnalyzer(detector.Go, zap.NewNop())

	findings, err := analyzer.Analyze(context.Background(), pu, reg.For(detector.Go))
	require.NoError(t, err)
	assert.Empty(t, findings, "negative pattern should suppress this match")
}

func TestEngineRun(t *testing.T) {
	dir := t.TempDir()
	vulnFile := filepath.Join(dir, "vuln.go")
	require.NoError(t, os.WriteFile(vulnFile, []byte("package main\n\nfunc f() {\n\tdb.Query(input)\n}\n"), 0600))

	rule := makeRule(t, "GO-SQL-001", `db\.Query\(`, detector.Go)
	reg := rules.NewRegistry([]rules.Rule{rule}, nil, nil)

	cfg := &config.EngineConfig{
		Workers:        2,
		Timeout:        30 * time.Second,
		PerFileTimeout: 10 * time.Second,
	}
	pp := parser.NewPool()
	det := detector.New()
	eng := New(cfg, pp, reg, det, zap.NewNop())

	filesCh := make(chan resolver.FileUnit, 1)
	filesCh <- resolver.FileUnit{
		Path:    vulnFile,
		RelPath: "vuln.go",
		Size:    50,
	}
	close(filesCh)

	out := make(chan finding.Finding, 16)
	errs := make(chan error, 4)

	err := eng.Run(context.Background(), filesCh, out, errs)
	require.NoError(t, err)
	close(out)
	close(errs)

	var findings []finding.Finding
	for f := range out {
		findings = append(findings, f)
	}
	assert.Len(t, findings, 1)
	assert.Equal(t, "GO-SQL-001", findings[0].RuleID)
}

func TestEngineSkipsUnknownLanguage(t *testing.T) {
	dir := t.TempDir()
	mdFile := filepath.Join(dir, "README.md")
	require.NoError(t, os.WriteFile(mdFile, []byte("# hello"), 0600))

	rule := makeRule(t, "GO-SQL-001", `db\.Query\(`, detector.Go)
	reg := rules.NewRegistry([]rules.Rule{rule}, nil, nil)

	cfg := &config.EngineConfig{Workers: 1, PerFileTimeout: 5 * time.Second}
	eng := New(cfg, parser.NewPool(), reg, detector.New(), zap.NewNop())

	filesCh := make(chan resolver.FileUnit, 1)
	filesCh <- resolver.FileUnit{Path: mdFile, RelPath: "README.md"}
	close(filesCh)

	out := make(chan finding.Finding, 4)
	errs := make(chan error, 4)
	require.NoError(t, eng.Run(context.Background(), filesCh, out, errs))
	close(out)
	close(errs)

	var findings []finding.Finding
	for f := range out {
		findings = append(findings, f)
	}
	assert.Empty(t, findings)
}
