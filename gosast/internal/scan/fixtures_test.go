package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/baby-whales-pod/sast-scan/pkg/config"
	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

// TestRuleFixtures validates every built-in rule against its testdata fixtures.
//
// Directory layout:
//
//	testdata/fixtures/<lang>/<RULE-ID>/vuln.<ext>  — must produce ≥1 finding for that rule
//	testdata/fixtures/<lang>/<RULE-ID>/safe.<ext>  — must produce 0 findings for that rule
func TestRuleFixtures(t *testing.T) {
	// Resolve relative path from internal/scan to project root's testdata
	fixturesRoot := filepath.Join("..", "..", "testdata", "fixtures")
	if _, err := os.Stat(fixturesRoot); os.IsNotExist(err) {
		t.Skipf("testdata/fixtures not found at %s", fixturesRoot)
	}

	cfg := config.Default()
	cfg.Severity.FailOn = "" // prevent os.Exit inside test

	langDirs, err := os.ReadDir(fixturesRoot)
	require.NoError(t, err)

	for _, langEntry := range langDirs {
		if !langEntry.IsDir() {
			continue
		}
		langDir := filepath.Join(fixturesRoot, langEntry.Name())

		ruleDirs, err := os.ReadDir(langDir)
		require.NoError(t, err)

		for _, ruleEntry := range ruleDirs {
			if !ruleEntry.IsDir() {
				continue
			}
			ruleID := ruleEntry.Name()
			ruleDir := filepath.Join(langDir, ruleID)

			vulnFile, safeFile := fixtureFiles(ruleDir)
			if vulnFile == "" || safeFile == "" {
				t.Logf("skipping %s/%s: missing vuln or safe fixture", langEntry.Name(), ruleID)
				continue
			}

			langName := langEntry.Name()
			t.Run(langName+"/"+ruleID, func(t *testing.T) {
				scanner, err := New(cfg, zap.NewNop())
				require.NoError(t, err)

				// vuln fixture: rule must fire
				t.Run("vuln_triggers", func(t *testing.T) {
					result, err := scanner.Run(context.Background(), []string{vulnFile})
					require.NoError(t, err)
					require.NotNil(t, result)

					matched := findingsForRule(result.ActiveFindings(), ruleID)
					assert.NotEmpty(t, matched,
						"vuln fixture %s must trigger rule %s (active findings: %d, rule hits: 0)",
						filepath.Base(vulnFile), ruleID, len(result.ActiveFindings()))
				})

				// safe fixture: rule must not fire
				t.Run("safe_clean", func(t *testing.T) {
					result, err := scanner.Run(context.Background(), []string{safeFile})
					require.NoError(t, err)
					require.NotNil(t, result)

					matched := findingsForRule(result.ActiveFindings(), ruleID)
					assert.Empty(t, matched,
						"safe fixture %s must NOT trigger rule %s", filepath.Base(safeFile), ruleID)
				})
			})
		}
	}
}

// fixtureFiles locates the vuln.* and safe.* files in a fixture directory.
func fixtureFiles(dir string) (vulnFile, safeFile string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "vuln."):
			vulnFile = filepath.Join(dir, name)
		case strings.HasPrefix(name, "safe."):
			safeFile = filepath.Join(dir, name)
		}
	}
	return
}

// findingsForRule filters a finding slice to those matching ruleID.
func findingsForRule(findings []finding.Finding, ruleID string) []finding.Finding {
	var out []finding.Finding
	for _, f := range findings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}
