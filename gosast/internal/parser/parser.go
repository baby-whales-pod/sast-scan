// Package parser provides language-aware source code parsing producing IRNode trees.
package parser

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/internal/resolver"
)

// Point is a 0-based row+column position (as tree-sitter reports).
type Point struct {
	Row    int
	Column int
}

// IRNode is the language-agnostic AST node our rules see.
// When CGO is enabled it wraps tree-sitter output; when not, it wraps line nodes.
type IRNode struct {
	// Kind is the tree-sitter node type (e.g. "call_expression") or "line" in fallback mode.
	Kind string
	// Text is the source text of this node (populated for leaf nodes).
	Text string
	// Location
	StartPt  Point
	EndPt    Point
	Language detector.Language
	Children []*IRNode
	parent   *IRNode
	field    string // field name in parent (populated when CGO is active)
}

// Parent returns the parent node, or nil if this is the root.
func (n *IRNode) Parent() *IRNode { return n.parent }

// Field returns the field name of this node within its parent.
func (n *IRNode) Field() string { return n.field }

// Find performs a depth-first search and returns all nodes of the given kind.
func (n *IRNode) Find(kind string) []*IRNode {
	var results []*IRNode
	n.walk(func(node *IRNode) bool {
		if node.Kind == kind {
			results = append(results, node)
		}
		return true // continue
	})
	return results
}

// FirstChild returns the first direct child with the given kind, or nil.
func (n *IRNode) FirstChild(kind string) *IRNode {
	for _, c := range n.Children {
		if c.Kind == kind {
			return c
		}
	}
	return nil
}

// walk performs a pre-order DFS. fn returns false to stop traversal.
func (n *IRNode) walk(fn func(*IRNode) bool) bool {
	if !fn(n) {
		return false
	}
	for _, c := range n.Children {
		if !c.walk(fn) {
			return false
		}
	}
	return true
}

// AllText returns the concatenated text of all leaf nodes in subtree order.
func (n *IRNode) AllText() string {
	if len(n.Children) == 0 {
		return n.Text
	}
	var sb strings.Builder
	n.walk(func(node *IRNode) bool {
		if len(node.Children) == 0 {
			sb.WriteString(node.Text)
		}
		return true
	})
	return sb.String()
}

// ParsedUnit is the output of parsing a single file.
type ParsedUnit struct {
	File     resolver.FileUnit
	Language detector.Language
	// Source is the raw file bytes (retained so aggregator can scan for suppression comments).
	Source []byte
	// Root is the root of the IR tree.
	Root *IRNode
	// ParseErr is set when tree-sitter reported error nodes (soft error).
	ParseErr error
}

// Parser parses files into ParsedUnit records.
type Parser interface {
	Parse(ctx context.Context, unit resolver.FileUnit, lang detector.Language) (*ParsedUnit, error)
	Close() error
}

// readContent reads the file at unit.Path into a byte slice.
func readContent(unit resolver.FileUnit) ([]byte, error) {
	data, err := os.ReadFile(filepath.Clean(unit.Path))
	if err != nil {
		return nil, fmt.Errorf("parser: read %q: %w", unit.Path, err)
	}
	return data, nil
}

// lineBasedParse builds a flat IRNode tree where each source line is a child
// of the root node. This is the v1.0 fallback used when CGO is unavailable
// or the language has no tree-sitter grammar.
func lineBasedParse(unit resolver.FileUnit, lang detector.Language, content []byte) *ParsedUnit {
	root := &IRNode{
		Kind:     "file",
		Text:     unit.Path,
		Language: lang,
	}

	scanner := bufio.NewScanner(bytes.NewReader(content))
	row := 0
	for scanner.Scan() {
		text := scanner.Text()
		node := &IRNode{
			Kind:     lineKind(text, lang),
			Text:     text,
			StartPt:  Point{Row: row, Column: 0},
			EndPt:    Point{Row: row, Column: len(text)},
			Language: lang,
			parent:   root,
		}
		root.Children = append(root.Children, node)
		row++
	}

	return &ParsedUnit{
		File:     unit,
		Language: lang,
		Source:   content,
		Root:     root,
	}
}

// lineKind assigns a semantic kind to a source line (best-effort heuristic).
func lineKind(line string, lang detector.Language) string {
	t := strings.TrimSpace(line)
	switch lang {
	case detector.Go:
		switch {
		case strings.HasPrefix(t, "//"):
			return "comment"
		case strings.HasPrefix(t, "import"):
			return "import"
		case strings.HasPrefix(t, "func "):
			return "function"
		case strings.HasPrefix(t, "package "):
			return "package"
		}
	case detector.Python:
		switch {
		case strings.HasPrefix(t, "#"):
			return "comment"
		case strings.HasPrefix(t, "import ") || strings.HasPrefix(t, "from "):
			return "import"
		case strings.HasPrefix(t, "def "):
			return "function"
		case strings.HasPrefix(t, "class "):
			return "class"
		}
	case detector.JavaScript, detector.TypeScript:
		switch {
		case strings.HasPrefix(t, "//"):
			return "comment"
		case strings.HasPrefix(t, "import ") || strings.HasPrefix(t, "require("):
			return "import"
		case strings.HasPrefix(t, "function "):
			return "function"
		}
	case detector.Java:
		switch {
		case strings.HasPrefix(t, "//"):
			return "comment"
		case strings.HasPrefix(t, "import "):
			return "import"
		}
	case detector.PHP:
		switch {
		case strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#"):
			return "comment"
		case strings.HasPrefix(t, "function "):
			return "function"
		}
	}
	return "line"
}
