//go:build cgo

// Package parser provides language-aware source code parsing.
// When CGO is available this file provides the full tree-sitter-backed
// implementation. See parser_nocgo.go for the pure-Go fallback.
package parser

import (
	"context"
	"fmt"
	"sync"

	sitter "github.com/smacker/go-tree-sitter"
	sitterjava "github.com/smacker/go-tree-sitter/java"
	sitterjs "github.com/smacker/go-tree-sitter/javascript"
	sitterphp "github.com/smacker/go-tree-sitter/php"
	sitterpython "github.com/smacker/go-tree-sitter/python"
	sitterts "github.com/smacker/go-tree-sitter/typescript/typescript"
	sittergo "github.com/smacker/go-tree-sitter/golang"

	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/internal/resolver"
)

// languageGrammar maps detector.Language to tree-sitter Language instances.
var languageGrammar = map[detector.Language]*sitter.Language{
	detector.Go:         sittergo.GetLanguage(),
	detector.Python:     sitterpython.GetLanguage(),
	detector.JavaScript: sitterjs.GetLanguage(),
	detector.TypeScript: sitterts.GetLanguage(),
	detector.Java:       sitterjava.GetLanguage(),
	detector.PHP:        sitterphp.GetLanguage(),
}

// parserPools holds a sync.Pool of *sitter.Parser per language.
// *sitter.Parser is not goroutine-safe; workers borrow/return via pool.
var parserPools = func() map[detector.Language]*sync.Pool {
	pools := make(map[detector.Language]*sync.Pool, len(languageGrammar))
	for lang, grammar := range languageGrammar {
		lang := lang
		grammar := grammar
		pools[lang] = &sync.Pool{
			New: func() interface{} {
				p := sitter.NewParser()
				p.SetLanguage(grammar)
				return p
			},
		}
	}
	return pools
}()

// pool is the concrete tree-sitter–backed parser implementation.
type pool struct{}

// NewPool creates a new Parser backed by tree-sitter (CGO).
func NewPool() Parser {
	return &pool{}
}

// Parse parses the file unit using tree-sitter and returns a ParsedUnit.
func (p *pool) Parse(ctx context.Context, unit resolver.FileUnit, lang detector.Language) (*ParsedUnit, error) {
	content, err := readContent(unit)
	if err != nil {
		return nil, err
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	pp, ok := parserPools[lang]
	if !ok {
		// Language not supported by tree-sitter; fall back to line-based IR
		return lineBasedParse(unit, lang, content), nil
	}

	// Borrow a parser from the pool
	sp := pp.Get().(*sitter.Parser)
	defer pp.Put(sp)

	tree, err := sp.ParseCtx(ctx, nil, content)
	if err != nil {
		return nil, fmt.Errorf("parser: tree-sitter: %w", err)
	}

	root := convertNode(tree.RootNode(), content, lang)

	return &ParsedUnit{
		File:     unit,
		Language: lang,
		Source:   content,
		Root:     root,
	}, nil
}

func (p *pool) Close() error { return nil }

// convertNode recursively converts a sitter.Node into our IRNode.
func convertNode(n *sitter.Node, src []byte, lang detector.Language) *IRNode {
	if n == nil {
		return nil
	}

	text := ""
	if n.ChildCount() == 0 {
		// Leaf node — capture text
		text = string(src[n.StartByte():n.EndByte()])
	}

	node := &IRNode{
		Kind:     n.Type(),
		Text:     text,
		StartPt:  Point{Row: int(n.StartPoint().Row), Column: int(n.StartPoint().Column)},
		EndPt:    Point{Row: int(n.EndPoint().Row), Column: int(n.EndPoint().Column)},
		Language: lang,
	}

	for i := 0; i < int(n.ChildCount()); i++ {
		child := convertNode(n.Child(i), src, lang)
		if child == nil {
			continue
		}
		child.parent = node
		node.Children = append(node.Children, child)
	}

	return node
}
