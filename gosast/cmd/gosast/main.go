// GoSAST command-line interface.
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/baby-whales-pod/sast-scan/internal/scan"
)

func main() {
	if err := newRoot().Execute(); err != nil {
		// Cobra already printed the error; set a non-zero exit if not set by a command.
		os.Exit(ExitError)
	}
}

// newRoot builds the root cobra command.
func newRoot() *cobra.Command {
	var cfgFile string
	var verbose bool
	var noColor bool

	root := &cobra.Command{
		Use:          "gosast",
		Short:        "GoSAST — static application security testing scanner",
		SilenceUsage: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			// Expose globals for sub-commands
			globalVerbose = verbose
			globalNoColor = noColor
			globalCfgFile = cfgFile
		},
	}

	root.PersistentFlags().StringVar(&cfgFile, "config", "", "path to .gosast.yml (default: auto-detect)")
	root.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose/debug output")
	root.PersistentFlags().BoolVar(&noColor, "no-color", false, "disable ANSI colour output")

	root.AddCommand(
		newScanCmd(),
		newRulesCmd(),
		newReportCmd(),
		newVersionCmd(),
	)
	return root
}

// globals set by PersistentPreRun (avoid threading flags through every function).
var (
	globalVerbose bool
	globalNoColor bool
	globalCfgFile string
)

// buildLogger creates a zap logger appropriate for the verbosity level.
func buildLogger(verbose bool) *zap.Logger {
	if verbose {
		logger, _ := zap.NewDevelopment()
		return logger
	}
	logger, _ := zap.NewProduction()
	return logger
}

// die prints msg to stderr and exits with code.
func die(code int, format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(code)
}

// scanVersion returns the current version string from the scan package.
func scanVersion() string { return scan.Version }
