// Package engine implements the two-stage SAST analysis pipeline.
// Stage 1 (parse workers): FileUnit → ParsedUnit via parser.Parser.
// Stage 2 (analyze workers): ParsedUnit → []finding.Finding via pattern matching.
// A single-goroutine aggregator collects findings from stage 2.
package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/internal/parser"
	"github.com/baby-whales-pod/sast-scan/internal/resolver"
	"github.com/baby-whales-pod/sast-scan/internal/rules"
	"github.com/baby-whales-pod/sast-scan/pkg/config"
	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

// Analyzer evaluates rules against a parsed unit.
type Analyzer interface {
	Language() detector.Language
	Analyze(ctx context.Context, unit *parser.ParsedUnit, rules []*rules.Rule) ([]finding.Finding, error)
}

// PatternAnalyzer is the v1.0 implementation — pure regex pattern matching.
type PatternAnalyzer struct {
	lang detector.Language
	log  *zap.Logger
}

// NewPatternAnalyzer creates a PatternAnalyzer for the given language.
func NewPatternAnalyzer(lang detector.Language, log *zap.Logger) *PatternAnalyzer {
	if log == nil {
		log = zap.NewNop()
	}
	return &PatternAnalyzer{lang: lang, log: log}
}

func (a *PatternAnalyzer) Language() detector.Language { return a.lang }

// Analyze applies rules to a ParsedUnit and returns any findings.
func (a *PatternAnalyzer) Analyze(ctx context.Context, unit *parser.ParsedUnit, ruleSet []*rules.Rule) ([]finding.Finding, error) {
	if len(ruleSet) == 0 {
		return nil, nil
	}

	// Collect all source lines for efficient iteration
	sourceLines := strings.Split(string(unit.Source), "\n")
	var findings []finding.Finding

	for _, rule := range ruleSet {
		if ctx.Err() != nil {
			return findings, ctx.Err()
		}
		ruleFindings := a.applyRule(rule, unit, sourceLines)
		findings = append(findings, ruleFindings...)
	}
	return findings, nil
}

// applyRule applies a single rule's patterns to the parsed unit.
// For regex patterns (v1.0), we apply the regex to each source line directly.
func (a *PatternAnalyzer) applyRule(rule *rules.Rule, unit *parser.ParsedUnit, sourceLines []string) []finding.Finding {
	var findings []finding.Finding

	for i := range rule.Patterns {
		re := rule.CompiledRegex(i)
		if re == nil {
			// Non-regex pattern kinds (call, import, literal) require AST — v1.1
			continue
		}
		reNot := rule.CompiledRegexNot(i)

		// Apply regex directly to each source line
		for lineIdx, lineText := range sourceLines {
			// Skip empty lines
			if len(lineText) == 0 {
				continue
			}

			loc := re.FindStringIndex(lineText)
			if loc == nil {
				continue
			}
			if reNot != nil && reNot.MatchString(lineText) {
				continue
			}

			f := finding.Finding{
				RuleID:   rule.ID,
				Message:  rule.Message,
				Severity: rule.Severity,
				Category: rule.Category,
				CWE:      rule.CWE,
				OWASP:    rule.OWASP,
				Language: string(unit.Language),
				Metadata: rule.Metadata,
				Location: finding.Location{
					File:      unit.File.RelPath,
					StartLine: lineIdx + 1, // 1-based
					StartCol:  loc[0] + 1,
					EndLine:   lineIdx + 1,
					EndCol:    loc[1] + 1,
					Snippet:   lineText,
				},
			}
			f.ComputeFingerprint()
			findings = append(findings, f)
		}
	}

	return findings
}

// Engine owns the worker pool and channel topology.
type Engine struct {
	cfg       *config.EngineConfig
	parserP   parser.Parser
	registry  *rules.Registry
	analyzers map[detector.Language]Analyzer
	det       detector.Detector
	log       *zap.Logger
}

// New creates an Engine.
func New(cfg *config.EngineConfig, p parser.Parser, reg *rules.Registry, det detector.Detector, log *zap.Logger) *Engine {
	if log == nil {
		log = zap.NewNop()
	}
	analyzers := make(map[detector.Language]Analyzer)
	for _, lang := range detector.Supported() {
		analyzers[lang] = NewPatternAnalyzer(lang, log)
	}
	return &Engine{
		cfg:       cfg,
		parserP:   p,
		registry:  reg,
		analyzers: analyzers,
		det:       det,
		log:       log,
	}
}

// Run executes the two-stage pipeline over the file stream.
// It emits findings on out and non-fatal errors on errs.
// Both channels are closed when the pipeline completes.
func (e *Engine) Run(
	ctx context.Context,
	files <-chan resolver.FileUnit,
	out chan<- finding.Finding,
	errs chan<- error,
) error {
	workers := e.cfg.Workers
	if workers <= 0 {
		workers = 4
	}

	// Channel buffers as per architect spec
	parseQ := make(chan resolver.FileUnit, 2*workers)
	analyzeQ := make(chan *parser.ParsedUnit, 2*workers)

	// Stage 0: forward file units to parseQ
	go func() {
		defer close(parseQ)
		for unit := range files {
			select {
			case parseQ <- unit:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Stage 1: parse workers
	var parseWg sync.WaitGroup
	for i := 0; i < workers; i++ {
		parseWg.Add(1)
		go func() {
			defer parseWg.Done()
			for unit := range parseQ {
				pu, err := e.parseFile(ctx, unit)
				if err != nil {
					select {
					case errs <- err:
					default:
					}
					continue
				}
				if pu == nil {
					continue
				}
				select {
				case analyzeQ <- pu:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Close analyzeQ when all parsers finish
	go func() {
		parseWg.Wait()
		close(analyzeQ)
	}()

	// Stage 2: analyze workers
	var analyzeWg sync.WaitGroup
	for i := 0; i < workers; i++ {
		analyzeWg.Add(1)
		go func() {
			defer analyzeWg.Done()
			for pu := range analyzeQ {
				findings, err := e.analyzeUnit(ctx, pu)
				if err != nil {
					select {
					case errs <- fmt.Errorf("engine: analyze %q: %w", pu.File.Path, err):
					default:
					}
					continue
				}
				for _, f := range findings {
					select {
					case out <- f:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}

	analyzeWg.Wait()
	return nil
}

// parseFile detects the language and parses a single file.
func (e *Engine) parseFile(ctx context.Context, unit resolver.FileUnit) (*parser.ParsedUnit, error) {
	// Detect language
	lang, err := e.det.Detect(unit)
	if err != nil {
		return nil, err
	}
	if lang == detector.Unknown {
		return nil, nil // skip unknown languages
	}
	if len(e.registry.For(lang)) == 0 {
		return nil, nil // no rules for this language
	}

	unit.Language = string(lang)

	pfTimeout := e.cfg.PerFileTimeout
	if pfTimeout <= 0 {
		pfTimeout = 30 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, pfTimeout)
	defer cancel()

	pu, err := e.parserP.Parse(pctx, unit, lang)
	if err != nil {
		return nil, fmt.Errorf("engine: parse %q: %w", unit.Path, err)
	}
	return pu, nil
}

// analyzeUnit applies rules to a parsed unit.
func (e *Engine) analyzeUnit(ctx context.Context, pu *parser.ParsedUnit) ([]finding.Finding, error) {
	lang := pu.Language
	analyzer, ok := e.analyzers[lang]
	if !ok {
		// Use generic analyzer
		analyzer = NewPatternAnalyzer(lang, e.log)
	}

	ruleSet := e.registry.For(lang)
	if len(ruleSet) == 0 {
		return nil, nil
	}

	pfTimeout := e.cfg.PerFileTimeout
	if pfTimeout <= 0 {
		pfTimeout = 30 * time.Second
	}
	actx, cancel := context.WithTimeout(ctx, pfTimeout)
	defer cancel()

	return analyzer.Analyze(actx, pu, ruleSet)
}

// ReadFileSource is a helper that reads file content by absolute path.
// Used by the aggregator's SourceProvider.
func ReadFileSource(absPath string) ([]byte, bool) {
	data, err := os.ReadFile(filepath.Clean(absPath))
	if err != nil {
		return nil, false
	}
	return data, true
}
