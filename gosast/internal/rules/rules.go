// Package rules loads, validates, and indexes SAST detection rules.
// Built-in rules are embedded at compile time via go:embed.
package rules

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/baby-whales-pod/sast-scan/internal/detector"
	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

//go:embed builtin/**
var builtinFS embed.FS

// PatternKind classifies a rule pattern.
type PatternKind string

const (
	PatternRegex   PatternKind = "regex"   // raw-source regex (v1.0 primary mode)
	PatternCall    PatternKind = "call"    // function/method call (future AST)
	PatternImport  PatternKind = "import"  // import detection (future AST)
	PatternLiteral PatternKind = "literal" // string-literal contents (future AST)
)

// ArgMatch describes a constraint on a function argument.
type ArgMatch struct {
	Index  int    `yaml:"index"`
	Regex  string `yaml:"regex"`
	Equals string `yaml:"equals,omitempty"`
}

// Pattern is a single matching criterion within a rule.
type Pattern struct {
	Kind       PatternKind `yaml:"kind"`
	Callee     string      `yaml:"callee,omitempty"`
	Import     string      `yaml:"import,omitempty"`
	Regex      string      `yaml:"regex,omitempty"`
	ArgMatches []ArgMatch  `yaml:"arg_matches,omitempty"`
	// PatternNot suppresses a match when this regex also matches the line.
	PatternNot string `yaml:"pattern_not,omitempty"`

	compiled    *regexp.Regexp
	compiledNot *regexp.Regexp
}

// Rule is a single SAST detection rule loaded from YAML.
type Rule struct {
	ID        string              `yaml:"id"`
	Message   string              `yaml:"message"`
	Severity  finding.Severity    `yaml:"severity"`
	Languages []detector.Language `yaml:"languages"`
	Category  string              `yaml:"category,omitempty"`
	CWE       []string            `yaml:"cwe,omitempty"`
	OWASP     []string            `yaml:"owasp,omitempty"`
	Patterns  []Pattern           `yaml:"patterns"`
	Metadata  map[string]string   `yaml:"metadata,omitempty"`
	// Remediation and References are convenience fields shown in reports.
	Remediation string   `yaml:"remediation,omitempty"`
	References  []string `yaml:"references,omitempty"`
}

// ruleFile is the YAML envelope for a rule file (can hold multiple rules).
type ruleFile struct {
	Rules []Rule `yaml:"rules"`
}

// Validate checks that the rule is complete and compiles all regexes.
// Regexes are compiled exactly once here and reused from Pattern.compiled.
func (r *Rule) Validate() error {
	if r.ID == "" {
		return fmt.Errorf("rule missing id")
	}
	if r.Message == "" {
		return fmt.Errorf("rule %q missing message", r.ID)
	}
	if !r.Severity.IsValid() {
		return fmt.Errorf("rule %q: invalid severity %q", r.ID, r.Severity)
	}
	if len(r.Languages) == 0 {
		return fmt.Errorf("rule %q: languages list is empty", r.ID)
	}
	if len(r.Patterns) == 0 {
		return fmt.Errorf("rule %q: patterns list is empty", r.ID)
	}
	for i := range r.Patterns {
		p := &r.Patterns[i]
		// Default kind to regex
		if p.Kind == "" {
			p.Kind = PatternRegex
		}
		switch p.Kind {
		case PatternRegex, PatternCall, PatternImport, PatternLiteral:
		default:
			return fmt.Errorf("rule %q pattern[%d]: unknown kind %q", r.ID, i, p.Kind)
		}
		if p.Regex != "" {
			re, err := regexp.Compile(p.Regex)
			if err != nil {
				return fmt.Errorf("rule %q pattern[%d]: invalid regex: %w", r.ID, i, err)
			}
			p.compiled = re
		}
		if p.PatternNot != "" {
			re, err := regexp.Compile(p.PatternNot)
			if err != nil {
				return fmt.Errorf("rule %q pattern[%d]: invalid pattern_not: %w", r.ID, i, err)
			}
			p.compiledNot = re
		}
	}
	return nil
}

// AppliesTo reports whether this rule targets the given language.
func (r *Rule) AppliesTo(lang detector.Language) bool {
	for _, l := range r.Languages {
		if strings.EqualFold(string(l), string(lang)) {
			return true
		}
	}
	return false
}

// CompiledRegex returns the pre-compiled regex for pattern i.
func (r *Rule) CompiledRegex(i int) *regexp.Regexp {
	if i < 0 || i >= len(r.Patterns) {
		return nil
	}
	return r.Patterns[i].compiled
}

// CompiledRegexNot returns the pre-compiled negative regex for pattern i.
func (r *Rule) CompiledRegexNot(i int) *regexp.Regexp {
	if i < 0 || i >= len(r.Patterns) {
		return nil
	}
	return r.Patterns[i].compiledNot
}

// LoadBuiltin loads the embedded built-in rule pack.
func LoadBuiltin() ([]Rule, error) {
	return loadFromFS(builtinFS, "builtin")
}

// LoadDir loads all .yml/.yaml rule files from a directory (non-recursive).
func LoadDir(path string) ([]Rule, error) {
	dirFS := os.DirFS(path)
	return loadFromFS(dirFS.(fs.ReadDirFS), ".")
}

// LoadFile loads rules from a single YAML file path.
func LoadFile(path string) ([]Rule, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("rules: read %q: %w", path, err)
	}
	return parseRules(data, path)
}

// LoadBytes loads rules from raw YAML bytes (used in tests).
func LoadBytes(data []byte) ([]Rule, error) {
	return parseRules(data, "<bytes>")
}

// loadFromFS loads all YAML rule files from an fs.ReadDirFS rooted at dir.
func loadFromFS(fsys fs.ReadDirFS, dir string) ([]Rule, error) {
	var all []Rule
	err := fs.WalkDir(fsys, dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return fmt.Errorf("rules: read %q: %w", path, err)
		}
		rules, err := parseRules(data, path)
		if err != nil {
			// Log but continue — a bad rule file should not abort the scan
			return nil
		}
		all = append(all, rules...)
		return nil
	})
	return all, err
}

// parseRules parses a YAML rule file from raw bytes.
func parseRules(data []byte, source string) ([]Rule, error) {
	var rf ruleFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("rules: parse %q: %w", source, err)
	}
	rules := make([]Rule, 0, len(rf.Rules))
	for i := range rf.Rules {
		r := rf.Rules[i]
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("rules: %s[%d]: %w", source, i, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// Registry indexes rules by language for fast lookup.
type Registry struct {
	byLang map[detector.Language][]*Rule
	all    []*Rule
}

// NewRegistry creates a Registry from a slice of rules, applying enable/disable filters.
func NewRegistry(loaded []Rule, enable, disable []string) *Registry {
	disabledSet := make(map[string]bool, len(disable))
	for _, id := range disable {
		disabledSet[id] = true
	}
	enabledSet := make(map[string]bool, len(enable))
	for _, id := range enable {
		enabledSet[id] = true
	}

	reg := &Registry{
		byLang: make(map[detector.Language][]*Rule),
	}

	for i := range loaded {
		r := &loaded[i]
		if disabledSet[r.ID] {
			continue
		}
		if len(enabledSet) > 0 && !enabledSet[r.ID] {
			continue
		}
		reg.all = append(reg.all, r)
		for _, lang := range r.Languages {
			reg.byLang[lang] = append(reg.byLang[lang], r)
		}
	}
	return reg
}

// For returns all rules applicable to the given language.
func (r *Registry) For(lang detector.Language) []*Rule {
	return r.byLang[lang]
}

// All returns all rules in the registry.
func (r *Registry) All() []*Rule {
	return r.all
}

// Count returns the total number of rules.
func (r *Registry) Count() int {
	return len(r.all)
}
