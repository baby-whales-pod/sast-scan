package rules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

const sampleYAML = `
rules:
  - id: TEST-001
    message: "Test SQL injection"
    severity: high
    languages: [go]
    category: injection
    cwe: [CWE-89]
    patterns:
      - kind: regex
        regex: 'db\.Query\('
`

func TestLoadBytes(t *testing.T) {
	rules, err := LoadBytes([]byte(sampleYAML))
	require.NoError(t, err)
	require.Len(t, rules, 1)

	r := rules[0]
	assert.Equal(t, "TEST-001", r.ID)
	assert.Equal(t, finding.SeverityHigh, r.Severity)
	assert.NotNil(t, r.CompiledRegex(0))
}

func TestValidate(t *testing.T) {
	valid := Rule{
		ID:        "X-001",
		Message:   "msg",
		Severity:  finding.SeverityLow,
		Languages: []detector.Language{detector.Go},
		Patterns:  []Pattern{{Kind: PatternRegex, Regex: "foo"}},
	}
	assert.NoError(t, valid.Validate())

	tests := []struct {
		name    string
		mutate  func(*Rule)
		wantErr string
	}{
		{"missing id", func(r *Rule) { r.ID = "" }, "missing id"},
		{"missing message", func(r *Rule) { r.Message = "" }, "missing message"},
		{"bad severity", func(r *Rule) { r.Severity = "extreme" }, "invalid severity"},
		{"no languages", func(r *Rule) { r.Languages = nil }, "languages list is empty"},
		{"no patterns", func(r *Rule) { r.Patterns = nil }, "patterns list is empty"},
		{"bad regex", func(r *Rule) { r.Patterns[0].Regex = "[invalid" }, "invalid regex"},
		{"unknown kind", func(r *Rule) { r.Patterns[0].Kind = "ast" }, "unknown kind"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := valid // copy
			r.Patterns = []Pattern{{Kind: PatternRegex, Regex: "foo"}} // fresh copy
			tt.mutate(&r)
			err := r.Validate()
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestAppliesTo(t *testing.T) {
	r := Rule{Languages: []detector.Language{detector.Go, detector.Python}}
	assert.True(t, r.AppliesTo(detector.Go))
	assert.True(t, r.AppliesTo(detector.Python))
	assert.False(t, r.AppliesTo(detector.Java))
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "rules.yml")
	require.NoError(t, os.WriteFile(p, []byte(sampleYAML), 0600))

	rules, err := LoadFile(p)
	require.NoError(t, err)
	assert.Len(t, rules, 1)
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yml"), []byte(sampleYAML), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.yml"), []byte(sampleYAML), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ignore.txt"), []byte("not yaml"), 0600))

	rules, err := LoadDir(dir)
	require.NoError(t, err)
	assert.Len(t, rules, 2)
}

func TestLoadBuiltin(t *testing.T) {
	rules, err := LoadBuiltin()
	require.NoError(t, err)
	assert.NotEmpty(t, rules, "built-in rules should not be empty")

	// Every built-in rule should be valid
	for _, r := range rules {
		assert.True(t, r.Severity.IsValid(), "rule %s has invalid severity", r.ID)
		assert.NotEmpty(t, r.Languages, "rule %s has no languages", r.ID)
	}
}

func TestRegistry(t *testing.T) {
	yaml := `
rules:
  - id: GO-001
    message: m
    severity: high
    languages: [go]
    patterns:
      - kind: regex
        regex: foo
  - id: PY-001
    message: m
    severity: medium
    languages: [python]
    patterns:
      - kind: regex
        regex: bar
  - id: BOTH-001
    message: m
    severity: low
    languages: [go, python]
    patterns:
      - kind: regex
        regex: baz
`
	rules, err := LoadBytes([]byte(yaml))
	require.NoError(t, err)

	reg := NewRegistry(rules, nil, nil)
	assert.Equal(t, 3, reg.Count())

	goRules := reg.For(detector.Go)
	assert.Len(t, goRules, 2) // GO-001 + BOTH-001

	pyRules := reg.For(detector.Python)
	assert.Len(t, pyRules, 2) // PY-001 + BOTH-001

	javaRules := reg.For(detector.Java)
	assert.Empty(t, javaRules)
}

func TestRegistryDisable(t *testing.T) {
	rules, err := LoadBytes([]byte(sampleYAML))
	require.NoError(t, err)

	reg := NewRegistry(rules, nil, []string{"TEST-001"})
	assert.Equal(t, 0, reg.Count())
}

func TestRegistryEnable(t *testing.T) {
	yaml := `
rules:
  - id: A-001
    message: m
    severity: high
    languages: [go]
    patterns:
      - kind: regex
        regex: foo
  - id: B-001
    message: m
    severity: high
    languages: [go]
    patterns:
      - kind: regex
        regex: bar
`
	rules, err := LoadBytes([]byte(yaml))
	require.NoError(t, err)

	reg := NewRegistry(rules, []string{"A-001"}, nil)
	assert.Equal(t, 1, reg.Count())
	assert.Equal(t, "A-001", reg.All()[0].ID)
}
