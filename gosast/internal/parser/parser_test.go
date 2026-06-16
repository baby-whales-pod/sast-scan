package parser

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/internal/resolver"
)

func makeUnit(t *testing.T, dir, name, content string) resolver.FileUnit {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0600))
	info, _ := os.Stat(p)
	return resolver.FileUnit{Path: p, RelPath: name, Size: info.Size()}
}

func TestParseGoFile(t *testing.T) {
	dir := t.TempDir()
	unit := makeUnit(t, dir, "main.go", `package main

import "fmt"

func main() {
	fmt.Println("hello")
}
`)
	p := NewPool()
	pu, err := p.Parse(context.Background(), unit, detector.Go)
	require.NoError(t, err)
	require.NotNil(t, pu)
	assert.Equal(t, detector.Go, pu.Language)
	assert.NotNil(t, pu.Root)
	assert.NotEmpty(t, pu.Source)
}

func TestParsePythonFile(t *testing.T) {
	dir := t.TempDir()
	unit := makeUnit(t, dir, "app.py", `#!/usr/bin/env python3
import hashlib

def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()
`)
	p := NewPool()
	pu, err := p.Parse(context.Background(), unit, detector.Python)
	require.NoError(t, err)
	require.NotNil(t, pu)
	assert.Equal(t, detector.Python, pu.Language)
}

func TestParseContextCancelled(t *testing.T) {
	dir := t.TempDir()
	unit := makeUnit(t, dir, "main.go", "package main\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	p := NewPool()
	_, err := p.Parse(ctx, unit, detector.Go)
	// Should return context error
	assert.Error(t, err)
}

func TestIRNodeFind(t *testing.T) {
	root := &IRNode{Kind: "file"}
	child1 := &IRNode{Kind: "function", parent: root}
	child2 := &IRNode{Kind: "line", parent: root}
	grandchild := &IRNode{Kind: "function", parent: child1}
	root.Children = []*IRNode{child1, child2}
	child1.Children = []*IRNode{grandchild}

	results := root.Find("function")
	assert.Len(t, results, 2)
}

func TestIRNodeFirstChild(t *testing.T) {
	root := &IRNode{Kind: "file"}
	child := &IRNode{Kind: "import", parent: root}
	root.Children = []*IRNode{child}

	assert.Equal(t, child, root.FirstChild("import"))
	assert.Nil(t, root.FirstChild("function"))
}

func TestLineKind(t *testing.T) {
	tests := []struct {
		line string
		lang detector.Language
		want string
	}{
		{"// comment", detector.Go, "comment"},
		{"import \"fmt\"", detector.Go, "import"},
		{"func foo()", detector.Go, "function"},
		{"# comment", detector.Python, "comment"},
		{"def bar():", detector.Python, "function"},
		{"// comment", detector.JavaScript, "comment"},
		{"import React from 'react'", detector.JavaScript, "import"},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			assert.Equal(t, tt.want, lineKind(tt.line, tt.lang))
		})
	}
}

func TestAllText(t *testing.T) {
	root := &IRNode{Kind: "root"}
	root.Children = []*IRNode{
		{Kind: "leaf", Text: "hello "},
		{Kind: "leaf", Text: "world"},
	}
	assert.Equal(t, "hello world", root.AllText())
}
