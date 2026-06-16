//go:build !cgo

// Package parser provides language-aware source code parsing.
// This file is compiled when CGO is disabled. It provides a pure-Go
// line-based IR that the engine's regex pattern matching can use.
// All functionality is identical to the CGO version except the IR nodes
// are lines rather than AST nodes.
package parser

import (
	"context"

	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/internal/resolver"
)

type pool struct{}

// NewPool creates a new Parser backed by the pure-Go line-based parser.
func NewPool() Parser {
	return &pool{}
}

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
	return lineBasedParse(unit, lang, content), nil
}

func (p *pool) Close() error { return nil }
