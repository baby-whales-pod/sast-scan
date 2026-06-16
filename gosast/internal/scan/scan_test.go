package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/baby-whales-pod/sast-scan/pkg/config"
)

func TestScannerNew(t *testing.T) {
	cfg := config.Default()
	scanner, err := New(cfg, zap.NewNop())
	require.NoError(t, err)
	assert.NotNil(t, scanner)
}

func TestScannerRun(t *testing.T) {
	// Create a temporary Go file with a known vulnerability
	dir := t.TempDir()
	vulnFile := filepath.Join(dir, "vuln.go")
	src := `package main

import (
	"database/sql"
	"fmt"
)

func query(db *sql.DB, userInput string) {
	query := fmt.Sprintf("SELECT * FROM users WHERE id = %s", userInput)
	db.Query(query)
}
`
	require.NoError(t, os.WriteFile(vulnFile, []byte(src), 0600))

	cfg := config.Default()
	scanner, err := New(cfg, zap.NewNop())
	require.NoError(t, err)

	result, err := scanner.Run(context.Background(), []string{dir})
	require.NoError(t, err)
	require.NotNil(t, result)

	// Should find at least the SQL injection
	assert.NotEmpty(t, result.Findings, "expected at least one finding in vulnerable file")
}

func TestScannerEmptyDir(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	scanner, err := New(cfg, zap.NewNop())
	require.NoError(t, err)

	result, err := scanner.Run(context.Background(), []string{dir})
	require.NoError(t, err)
	assert.Empty(t, result.Findings)
}
