// Package scan is the glue layer that wires resolver, detector, parser,
// engine, aggregator, and reporter into a single Scanner.Run call.
package scan

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/baby-whales-pod/sast-scan/internal/aggregator"
	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/internal/engine"
	"github.com/baby-whales-pod/sast-scan/internal/parser"
	"github.com/baby-whales-pod/sast-scan/internal/resolver"
	"github.com/baby-whales-pod/sast-scan/internal/rules"
	"github.com/baby-whales-pod/sast-scan/pkg/config"
	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

// Version is set by ldflags at build time.
var Version = "v1.0.0-dev"

// Scanner orchestrates a complete SAST scan run.
type Scanner struct {
	cfg      *config.Config
	resolver resolver.Resolver
	detector detector.Detector
	parser   parser.Parser
	engine   *engine.Engine
	agg      aggregator.Aggregator
	registry *rules.Registry
	log      *zap.Logger
}

// New creates a Scanner from a Config. It loads built-in and configured rules,
// initialises all sub-components, and returns a ready-to-use Scanner.
func New(cfg *config.Config, log *zap.Logger) (*Scanner, error) {
	if log == nil {
		log = zap.NewNop()
	}

	// Load rules
	allRules, err := loadRules(cfg, log)
	if err != nil {
		return nil, fmt.Errorf("scan: load rules: %w", err)
	}
	log.Info("rules loaded", zap.Int("count", len(allRules)))

	registry := rules.NewRegistry(allRules, cfg.Rules.Enable, cfg.Rules.Disable)

	// Build sub-components
	det := detector.New()
	pp := parser.NewPool()
	eng := engine.New(&cfg.Engine, pp, registry, det, log)

	// Aggregator — SourceProvider receives AbsFile (set by engine in Finding.Location.AbsFile).
	// This ensures suppression works regardless of process CWD.
	aggOpts := aggregator.Options{
		SourceProvider: func(absPath string) ([]byte, bool) {
			return engine.ReadFileSource(absPath)
		},
	}
	agg := aggregator.New(aggOpts)

	res := resolver.New(resolver.Options{
		Include:        cfg.Include,
		Exclude:        cfg.Exclude,
		MaxFileSize:    cfg.Engine.MaxFileSize,
		FollowSymlinks: cfg.Engine.FollowSymlinks,
		RespectIgnore:  true,
	})

	return &Scanner{
		cfg:      cfg,
		resolver: res,
		detector: det,
		parser:   pp,
		engine:   eng,
		agg:      agg,
		registry: registry,
		log:      log,
	}, nil
}

// Run executes the scan over the given root paths and returns the ScanResult.
func (s *Scanner) Run(ctx context.Context, roots []string) (*finding.ScanResult, error) {
	startedAt := time.Now()

	if s.cfg.Engine.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.cfg.Engine.Timeout)
		defer cancel()
	}

	// Resolve files
	files, resolveErrs := s.resolver.Resolve(ctx, roots)

	// Findings channel
	findingsCh := make(chan finding.Finding, 1024)
	engineErrs := make(chan error, 64)

	// Run engine pipeline in background
	engineDone := make(chan error, 1)
	go func() {
		err := s.engine.Run(ctx, files, findingsCh, engineErrs)
		close(findingsCh)
		engineDone <- err
	}()

	// Aggregator consumes findings (single goroutine)
	result, aggErr := s.agg.Consume(ctx, findingsCh)

	// Wait for engine to finish
	if err := <-engineDone; err != nil && aggErr == nil {
		aggErr = err
	}

	// Collect non-fatal errors
	close(engineErrs)
	for err := range engineErrs {
		if result != nil {
			result.Errors = append(result.Errors, err.Error())
		}
	}
	// Collect resolver errors (channel is closed by resolver goroutine)
	for err := range resolveErrs {
		if result != nil {
			result.Errors = append(result.Errors, err.Error())
		}
	}

	// Populate metadata
	if result == nil {
		result = &finding.ScanResult{}
	}
	result.Version = Version
	result.StartedAt = startedAt
	if len(roots) > 0 {
		result.Root = roots[0]
	}
	result.Stats.Duration = time.Since(startedAt)
	result.Stats.RulesEvaluated = s.registry.Count()
	result.Stats.FilesScanned = s.engine.FilesScanned() // S1 fix

	// Normalise timeout/cancellation errors so callers can use errors.Is
	if aggErr != nil && (errors.Is(aggErr, context.DeadlineExceeded) || errors.Is(aggErr, context.Canceled)) {
		return result, aggErr
	}

	return result, aggErr
}

// loadRules loads built-in rules and any user-configured additional rule directories/files.
func loadRules(cfg *config.Config, log *zap.Logger) ([]rules.Rule, error) {
	builtIn, err := rules.LoadBuiltin()
	if err != nil {
		log.Warn("failed to load built-in rules", zap.Error(err))
	}
	all := builtIn

	for _, path := range cfg.Rules.Paths {
		loaded, err := rules.LoadDir(path)
		if err != nil {
			log.Warn("failed to load rules from path", zap.String("path", path), zap.Error(err))
			continue
		}
		all = append(all, loaded...)
	}
	return all, nil
}
