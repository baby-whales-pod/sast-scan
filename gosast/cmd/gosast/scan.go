package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/baby-whales-pod/sast-scan/internal/reporter"
	"github.com/baby-whales-pod/sast-scan/internal/scan"
	"github.com/baby-whales-pod/sast-scan/pkg/config"
	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

func newScanCmd() *cobra.Command {
	var (
		format         string
		output         string
		failOn         string
		rulesPaths     []string
		workers        int
		timeout        time.Duration
		perFileTimeout time.Duration
	)

	cmd := &cobra.Command{
		Use:   "scan [flags] <path> [paths...]",
		Short: "Scan a file or directory for security vulnerabilities",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			logger := buildLogger(globalVerbose)
			defer logger.Sync() //nolint:errcheck

			cfg, err := config.Load(globalCfgFile)
			if err != nil {
				die(ExitBadArgs, "config: %v", err)
			}

			cfg.MergeFlags(&config.FlagSet{
				Format:         format,
				Output:         output,
				FailOn:         failOn,
				RulesPaths:     rulesPaths,
				Workers:        workers,
				Timeout:        timeout,
				PerFileTimeout: perFileTimeout,
			})

			if err := cfg.Validate(); err != nil {
				die(ExitBadArgs, "config validation: %v", err)
			}

			logger.Info("starting scan",
				zap.Strings("roots", args),
				zap.String("format", cfg.Output.Format),
				zap.Int("workers", cfg.Engine.Workers),
			)

			scanner, err := scan.New(cfg, logger)
			if err != nil {
				die(ExitError, "initialise scanner: %v", err)
			}

			result, runErr := scanner.Run(context.Background(), args)

			// BLOCKER-2 fix: use errors.Is to correctly detect wrapped timeout/cancel errors.
			if errors.Is(runErr, context.DeadlineExceeded) || errors.Is(runErr, context.Canceled) {
				writeReport(cfg, result, logger)
				os.Exit(ExitTimeout)
			}
			if runErr != nil {
				die(ExitError, "scan: %v", runErr)
			}

			writeReport(cfg, result, logger)
			applyFailOn(cfg, result)
			return nil
		},
	}

	cmd.Flags().StringVarP(&format, "format", "f", "", "output format: sarif|json|text|junit")
	cmd.Flags().StringVarP(&output, "output", "o", "", "output file path (default: stdout)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit 1 when findings at or above severity exist")
	cmd.Flags().StringArrayVar(&rulesPaths, "rules", nil, "additional rules directory (repeatable)")
	cmd.Flags().IntVar(&workers, "workers", 0, "parallel workers (default: GOMAXPROCS)")
	cmd.Flags().DurationVar(&timeout, "timeout", 0, "overall scan timeout (e.g. 5m, 30s)")
	cmd.Flags().DurationVar(&perFileTimeout, "per-file-timeout", 0, "per-file timeout (e.g. 30s)")
	return cmd
}

func writeReport(cfg *config.Config, result *finding.ScanResult, logger *zap.Logger) {
	if result == nil {
		return
	}
	rep, err := reporter.ForFormat(cfg.Output.Format)
	if err != nil {
		die(ExitBadArgs, "reporter: %v", err)
	}
	// Wire up NoColor for text reporter via type assertion
	if tr, ok := rep.(*reporter.TextReporter); ok {
		tr.NoColor = globalNoColor
	}

	var w io.Writer = os.Stdout
	if cfg.Output.Path != "" && cfg.Output.Path != "-" {
		f, err := os.Create(filepath.Clean(cfg.Output.Path))
		if err != nil {
			logger.Warn("cannot create output file, falling back to stdout",
				zap.String("path", cfg.Output.Path), zap.Error(err))
		} else {
			defer f.Close() //nolint:errcheck
			w = f
		}
	}

	if err := rep.Write(w, result); err != nil {
		logger.Error("write report failed", zap.Error(err))
	}
}

func applyFailOn(cfg *config.Config, result *finding.ScanResult) {
	if result == nil || cfg.Severity.FailOn == "" || !cfg.Severity.FailOn.IsValid() {
		return
	}
	if result.HasFindingsAtOrAbove(cfg.Severity.FailOn) {
		os.Exit(ExitFindings)
	}
}
