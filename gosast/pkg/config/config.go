// Package config provides configuration loading and merging for GoSAST.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

// Config is the top-level GoSAST configuration structure matching .gosast.yml.
type Config struct {
	Version  string         `yaml:"version"`
	Include  []string       `yaml:"include"`
	Exclude  []string       `yaml:"exclude"`
	Rules    RulesConfig    `yaml:"rules"`
	Severity SeverityConfig `yaml:"severity"`
	Engine   EngineConfig   `yaml:"engine"`
	Output   OutputConfig   `yaml:"output"`
}

// RulesConfig holds rule-loading settings.
type RulesConfig struct {
	// Paths are additional directories or YAML files to load rules from.
	Paths []string `yaml:"paths"`
	// Enable is an allowlist of rule IDs (all others disabled when non-empty).
	Enable []string `yaml:"enable"`
	// Disable is a blocklist of rule IDs.
	Disable []string `yaml:"disable"`
}

// SeverityConfig holds severity thresholds.
type SeverityConfig struct {
	// FailOn causes the scan to exit 1 when a finding at or above this severity exists.
	FailOn finding.Severity `yaml:"fail_on"`
}

// EngineConfig holds scanner engine tuning parameters.
type EngineConfig struct {
	// Workers is the number of parallel analysis goroutines (0 → GOMAXPROCS).
	Workers int `yaml:"workers"`
	// Timeout is the maximum duration for the entire scan.
	Timeout time.Duration `yaml:"timeout"`
	// PerFileTimeout is the maximum time to parse/analyze a single file.
	PerFileTimeout time.Duration `yaml:"per_file_timeout"`
	// MaxFileSize is the maximum file size in bytes to scan (0 = 10 MB default).
	MaxFileSize int64 `yaml:"max_file_size"`
	// FollowSymlinks enables following symbolic links during directory walks.
	FollowSymlinks bool `yaml:"follow_symlinks"`
}

// OutputConfig holds report output settings.
type OutputConfig struct {
	// Format is the output format: sarif, json, text, junit.
	Format string `yaml:"format"`
	// Path is the output file path. Use "-" for stdout.
	Path string `yaml:"path"`
}

// FlagSet holds CLI flag overrides that take precedence over the config file.
type FlagSet struct {
	Format         string
	Output         string
	FailOn         string
	RulesPaths     []string
	Workers        int
	Timeout        time.Duration
	PerFileTimeout time.Duration
	Verbose        bool
	NoColor        bool
}

const (
	defaultMaxFileSize    = 10 * 1024 * 1024 // 10 MB
	defaultTimeout        = 5 * time.Minute
	defaultPerFileTimeout = 30 * time.Second
	defaultFormat         = "text"
)

// Default returns a Config populated with sensible defaults.
func Default() *Config {
	return &Config{
		Version: "1",
		Severity: SeverityConfig{
			FailOn: finding.SeverityHigh,
		},
		Engine: EngineConfig{
			Workers:        runtime.GOMAXPROCS(0),
			Timeout:        defaultTimeout,
			PerFileTimeout: defaultPerFileTimeout,
			MaxFileSize:    defaultMaxFileSize,
		},
		Output: OutputConfig{
			Format: defaultFormat,
			Path:   "-",
		},
	}
}

// Load reads a .gosast.yml configuration file from path. If path is empty or
// the file does not exist, the default config is returned without error.
func Load(path string) (*Config, error) {
	cfg := Default()

	if path == "" {
		path = ".gosast.yml"
	}

	data, err := os.ReadFile(filepath.Clean(path))
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("config: read %q: %w", path, err)
	}

	// Parse on top of defaults
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("config: parse %q: %w", path, err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config: invalid %q: %w", path, err)
	}

	// Re-apply defaults for zero values that survived unmarshalling
	if cfg.Engine.Workers <= 0 {
		cfg.Engine.Workers = runtime.GOMAXPROCS(0)
	}
	if cfg.Engine.MaxFileSize <= 0 {
		cfg.Engine.MaxFileSize = defaultMaxFileSize
	}
	if cfg.Engine.Timeout <= 0 {
		cfg.Engine.Timeout = defaultTimeout
	}
	if cfg.Engine.PerFileTimeout <= 0 {
		cfg.Engine.PerFileTimeout = defaultPerFileTimeout
	}
	if cfg.Output.Path == "" {
		cfg.Output.Path = "-"
	}
	if cfg.Output.Format == "" {
		cfg.Output.Format = defaultFormat
	}

	return cfg, nil
}

// Validate checks the config for invalid values.
func (c *Config) Validate() error {
	if c.Severity.FailOn != "" && !c.Severity.FailOn.IsValid() {
		return fmt.Errorf("severity.fail_on %q is not a valid severity", c.Severity.FailOn)
	}
	validFormats := map[string]bool{"sarif": true, "json": true, "text": true, "junit": true, "": true}
	if !validFormats[strings.ToLower(c.Output.Format)] {
		return fmt.Errorf("output.format %q is not valid (sarif|json|text|junit)", c.Output.Format)
	}
	return nil
}

// MergeFlags applies CLI flags on top of the config. Flags take precedence.
func (c *Config) MergeFlags(flags *FlagSet) {
	if flags == nil {
		return
	}
	if flags.Format != "" {
		c.Output.Format = flags.Format
	}
	if flags.Output != "" {
		c.Output.Path = flags.Output
	}
	if flags.FailOn != "" {
		c.Severity.FailOn = finding.Severity(flags.FailOn)
	}
	if len(flags.RulesPaths) > 0 {
		c.Rules.Paths = append(c.Rules.Paths, flags.RulesPaths...)
	}
	if flags.Workers > 0 {
		c.Engine.Workers = flags.Workers
	}
	if flags.Timeout > 0 {
		c.Engine.Timeout = flags.Timeout
	}
	if flags.PerFileTimeout > 0 {
		c.Engine.PerFileTimeout = flags.PerFileTimeout
	}
}
