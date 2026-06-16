package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

func TestDefault(t *testing.T) {
	cfg := Default()
	assert.Equal(t, "1", cfg.Version)
	assert.Equal(t, runtime.GOMAXPROCS(0), cfg.Engine.Workers)
	assert.Equal(t, defaultTimeout, cfg.Engine.Timeout)
	assert.Equal(t, defaultPerFileTimeout, cfg.Engine.PerFileTimeout)
	assert.Equal(t, int64(defaultMaxFileSize), cfg.Engine.MaxFileSize)
	assert.Equal(t, "-", cfg.Output.Path)
	assert.Equal(t, "text", cfg.Output.Format)
}

func TestLoadMissing(t *testing.T) {
	cfg, err := Load("/nonexistent/path/.gosast.yml")
	require.NoError(t, err)
	assert.Equal(t, Default(), cfg)
}

func TestLoadValid(t *testing.T) {
	content := `
version: "1"
engine:
  workers: 8
  timeout: 10m
  per_file_timeout: 5s
severity:
  fail_on: critical
output:
  format: sarif
  path: result.sarif
`
	tmp := filepath.Join(t.TempDir(), ".gosast.yml")
	require.NoError(t, os.WriteFile(tmp, []byte(content), 0600))

	cfg, err := Load(tmp)
	require.NoError(t, err)
	assert.Equal(t, 8, cfg.Engine.Workers)
	assert.Equal(t, 10*time.Minute, cfg.Engine.Timeout)
	assert.Equal(t, 5*time.Second, cfg.Engine.PerFileTimeout)
	assert.Equal(t, finding.SeverityCritical, cfg.Severity.FailOn)
	assert.Equal(t, "sarif", cfg.Output.Format)
	assert.Equal(t, "result.sarif", cfg.Output.Path)
}

func TestLoadInvalidSeverity(t *testing.T) {
	content := "severity:\n  fail_on: extreme\n"
	tmp := filepath.Join(t.TempDir(), ".gosast.yml")
	require.NoError(t, os.WriteFile(tmp, []byte(content), 0600))
	_, err := Load(tmp)
	assert.Error(t, err)
}

func TestLoadInvalidFormat(t *testing.T) {
	content := "output:\n  format: pdf\n"
	tmp := filepath.Join(t.TempDir(), ".gosast.yml")
	require.NoError(t, os.WriteFile(tmp, []byte(content), 0600))
	_, err := Load(tmp)
	assert.Error(t, err)
}

func TestMergeFlags(t *testing.T) {
	cfg := Default()
	cfg.MergeFlags(&FlagSet{
		Format:  "json",
		Output:  "out.json",
		FailOn:  "medium",
		Workers: 16,
		Timeout: 2 * time.Minute,
	})
	assert.Equal(t, "json", cfg.Output.Format)
	assert.Equal(t, "out.json", cfg.Output.Path)
	assert.Equal(t, finding.SeverityMedium, cfg.Severity.FailOn)
	assert.Equal(t, 16, cfg.Engine.Workers)
	assert.Equal(t, 2*time.Minute, cfg.Engine.Timeout)
}

func TestMergeFlagsNil(t *testing.T) {
	cfg := Default()
	// Should not panic
	cfg.MergeFlags(nil)
	assert.Equal(t, Default(), cfg)
}
