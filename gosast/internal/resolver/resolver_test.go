package resolver

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "main.go")
	require.NoError(t, os.WriteFile(p, []byte("package main"), 0600))

	r := New(Options{})
	files, errs := r.Resolve(context.Background(), []string{p})

	var got []FileUnit
	for f := range files {
		got = append(got, f)
	}
	require.Empty(t, collect(errs))
	require.Len(t, got, 1)
	assert.Equal(t, p, got[0].Path)
}

func TestResolveDir(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.py"), []byte("print('hi')"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.md"), []byte("# readme"), 0600))

	r := New(Options{})
	files, errs := r.Resolve(context.Background(), []string{dir})

	var got []FileUnit
	for f := range files {
		got = append(got, f)
	}
	require.Empty(t, collect(errs))
	assert.Len(t, got, 3) // all three files, language detection is done elsewhere
}

func TestResolveExclude(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "gen.go"), []byte("// generated"), 0600))

	r := New(Options{Exclude: []string{"gen.go"}})
	files, _ := r.Resolve(context.Background(), []string{dir})

	var got []string
	for f := range files {
		got = append(got, filepath.Base(f.Path))
	}
	assert.Contains(t, got, "main.go")
	assert.NotContains(t, got, "gen.go")
}

func TestResolveSkipsAlwaysSkipDirs(t *testing.T) {
	dir := t.TempDir()
	nodeModules := filepath.Join(dir, "node_modules")
	require.NoError(t, os.MkdirAll(nodeModules, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.js"), []byte("const x=1"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(nodeModules, "lib.js"), []byte("const y=2"), 0600))

	r := New(Options{})
	files, _ := r.Resolve(context.Background(), []string{dir})

	var paths []string
	for f := range files {
		paths = append(paths, f.Path)
	}
	assert.Len(t, paths, 1)
	assert.Contains(t, paths[0], "app.js")
}

func TestResolveMaxFileSize(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small.go")
	large := filepath.Join(dir, "large.go")
	require.NoError(t, os.WriteFile(small, []byte("package main"), 0600))
	require.NoError(t, os.WriteFile(large, make([]byte, 200), 0600))

	r := New(Options{MaxFileSize: 100})
	files, _ := r.Resolve(context.Background(), []string{dir})

	var got []string
	for f := range files {
		got = append(got, filepath.Base(f.Path))
	}
	assert.Contains(t, got, "small.go")
	assert.NotContains(t, got, "large.go")
}

func TestResolveMissing(t *testing.T) {
	r := New(Options{})
	files, errs := r.Resolve(context.Background(), []string{"/nonexistent/path"})
	drain(files)
	errList := collect(errs)
	assert.NotEmpty(t, errList)
}

func TestResolveCancellation(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 50; i++ {
		p := filepath.Join(dir, filepath.Join(dir, "file"+itoa(i)+".go"))
		_ = os.WriteFile(p, []byte("package main"), 0600)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	r := New(Options{})
	files, errs := r.Resolve(ctx, []string{dir})
	drain(files)
	drain2(errs)
	// Should not hang
}

func collect(ch <-chan error) []error {
	var out []error
	for e := range ch {
		out = append(out, e)
	}
	return out
}

func drain(ch <-chan FileUnit) {
	for range ch {
	}
}

func drain2(ch <-chan error) {
	for range ch {
	}
}

func itoa(n int) string {
	return string(rune('0' + n%10))
}
