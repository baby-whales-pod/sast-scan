package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/baby-whales-pod/sast-scan/internal/reporter"
	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

func newReportCmd() *cobra.Command {
	var (
		format string
		output string
	)

	cmd := &cobra.Command{
		Use:   "report <json-result-file>",
		Short: "Re-generate a report from a saved JSON scan result",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := os.ReadFile(filepath.Clean(args[0]))
			if err != nil {
				die(ExitError, "read %q: %v", args[0], err)
			}
			var result finding.ScanResult
			if err := json.Unmarshal(data, &result); err != nil {
				die(ExitError, "parse JSON: %v", err)
			}

			rep, err := reporter.ForFormat(format)
			if err != nil {
				die(ExitBadArgs, "%v", err)
			}

			var w io.Writer = os.Stdout
			if output != "" && output != "-" {
				f, err := os.Create(filepath.Clean(output))
				if err != nil {
					die(ExitError, "create output file: %v", err)
				}
				defer f.Close() //nolint:errcheck
				w = f
			}

			return rep.Write(w, &result)
		},
	}

	cmd.Flags().StringVarP(&format, "format", "f", "text", "output format: sarif|json|text|junit")
	cmd.Flags().StringVarP(&output, "output", "o", "-", "output file (- = stdout)")
	return cmd
}
