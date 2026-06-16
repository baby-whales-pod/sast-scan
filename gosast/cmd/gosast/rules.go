package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/baby-whales-pod/sast-scan/internal/rules"
	"github.com/baby-whales-pod/sast-scan/pkg/config"
)

func newRulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Manage SAST rules",
	}
	cmd.AddCommand(newRulesListCmd(), newRulesValidateCmd())
	return cmd
}

func newRulesListCmd() *cobra.Command {
	var (
		language string
		format   string
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List available rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(globalCfgFile)
			if err != nil {
				die(ExitBadArgs, "config: %v", err)
			}

			all, err := rules.LoadBuiltin()
			if err != nil {
				die(ExitError, "load built-in rules: %v", err)
			}

			// Load user paths too
			for _, path := range cfg.Rules.Paths {
				loaded, err := rules.LoadDir(path)
				if err != nil {
					continue
				}
				all = append(all, loaded...)
			}

			// Filter by language
			if language != "" {
				var filtered []rules.Rule
				for _, r := range all {
					for _, l := range r.Languages {
						if strings.EqualFold(string(l), language) {
							filtered = append(filtered, r)
							break
						}
					}
				}
				all = filtered
			}

			switch format {
			case "json":
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(all)
			default:
				w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
				fmt.Fprintf(w, "ID\tSEVERITY\tLANGUAGES\tMESSAGE\n")
				fmt.Fprintf(w, "--\t--------\t---------\t-------\n")
				for _, r := range all {
					langs := make([]string, len(r.Languages))
					for i, l := range r.Languages {
						langs[i] = string(l)
					}
					msg := r.Message
					if len(msg) > 60 {
						msg = msg[:57] + "..."
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
						r.ID, r.Severity,
						strings.Join(langs, ","),
						msg,
					)
				}
				return w.Flush()
			}
		},
	}

	cmd.Flags().StringVarP(&language, "language", "l", "", "filter by language")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "output format: text|json")
	return cmd
}

func newRulesValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate <file> [files...]",
		Short: "Validate rule YAML files",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			anyErr := false
			for _, path := range args {
				loaded, err := rules.LoadFile(path)
				if err != nil {
					fmt.Fprintf(os.Stderr, "INVALID %s: %v\n", path, err)
					anyErr = true
					continue
				}
				fmt.Printf("OK %s: %d rule(s)\n", path, len(loaded))
			}
			if anyErr {
				os.Exit(ExitBadArgs)
			}
			return nil
		},
	}
}
