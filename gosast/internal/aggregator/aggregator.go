// Package aggregator performs deduplication and suppression of SAST findings.
// It runs as a single goroutine to avoid locking the dedup map.
package aggregator

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"sync"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

// DefaultSuppressionTag is the annotation text that suppresses findings.
const DefaultSuppressionTag = "gosast:ignore"

// Options configures the aggregator.
type Options struct {
	// Root is the scan root (for resolving relative paths).
	Root string
	// SuppressionTag is the comment text used for inline suppression.
	// Default: "gosast:ignore"
	SuppressionTag string
	// SourceProvider retrieves file source by absolute path.
	// Returns (content, true) on success, (nil, false) on failure.
	SourceProvider func(absPath string) ([]byte, bool)
}

// Aggregator reads findings from a channel, deduplicates by fingerprint, and
// applies inline suppression annotations. It runs as a single goroutine.
type Aggregator interface {
	Consume(ctx context.Context, in <-chan finding.Finding) (*finding.ScanResult, error)
}

type aggregator struct {
	opts       Options
	sourceCache map[string][]byte
	mu          sync.Mutex // only protects sourceCache
}

// New creates a new Aggregator.
func New(opts Options) Aggregator {
	if opts.SuppressionTag == "" {
		opts.SuppressionTag = DefaultSuppressionTag
	}
	return &aggregator{
		opts:        opts,
		sourceCache: make(map[string][]byte),
	}
}

// Consume reads from in until it is closed (or ctx is cancelled), then
// returns the deduplicated, suppressed ScanResult.
func (a *aggregator) Consume(ctx context.Context, in <-chan finding.Finding) (*finding.ScanResult, error) {
	seen := make(map[string]bool)
	var findings []finding.Finding

	for {
		select {
		case <-ctx.Done():
			return buildResult(findings, a.opts.Root), ctx.Err()
		case f, ok := <-in:
			if !ok {
				// Channel closed — we're done
				return buildResult(findings, a.opts.Root), nil
			}

			// Dedup by fingerprint
			if seen[f.Fingerprint] {
				continue
			}
			seen[f.Fingerprint] = true

			// Check for inline suppression
			a.checkSuppression(&f)

			findings = append(findings, f)
		}
	}
}

// checkSuppression checks whether the source line or the preceding line
// contains a suppression annotation, and marks the finding accordingly.
// It uses f.Location.AbsFile (absolute path) for the SourceProvider lookup
// so suppression works regardless of the process working directory.
func (a *aggregator) checkSuppression(f *finding.Finding) {
	if a.opts.SourceProvider == nil {
		return
	}

	// Use AbsFile when available; fall back to File (e.g. in tests that set
	// File directly without AbsFile).
	key := f.Location.AbsFile
	if key == "" {
		key = f.Location.File
	}
	src := a.getSource(key)
	if src == nil {
		return
	}

	tag := a.opts.SuppressionTag
	line := f.Location.StartLine // 1-based

	// Check current line and preceding line
	for _, l := range []int{line, line - 1} {
		if l < 1 {
			continue
		}
		lineText := getLine(src, l)
		if hasSuppression(lineText, tag, f.RuleID) {
			f.Suppressed = true
			f.SuppressReason = extractReason(lineText, tag)
			return
		}
	}
}

// getSource retrieves file content from cache or via SourceProvider.
func (a *aggregator) getSource(filePath string) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()

	if src, ok := a.sourceCache[filePath]; ok {
		return src
	}
	if a.opts.SourceProvider == nil {
		return nil
	}
	src, ok := a.opts.SourceProvider(filePath)
	if !ok {
		a.sourceCache[filePath] = nil
		return nil
	}
	a.sourceCache[filePath] = src
	return src
}

// getLine returns the n-th line (1-based) from src, or empty string.
func getLine(src []byte, n int) string {
	scanner := bufio.NewScanner(bytes.NewReader(src))
	cur := 0
	for scanner.Scan() {
		cur++
		if cur == n {
			return scanner.Text()
		}
	}
	return ""
}

// hasSuppression reports whether a line contains a suppression annotation
// that applies to ruleID (or all rules if no specific rule is listed).
func hasSuppression(line, tag, ruleID string) bool {
	idx := strings.Index(line, tag)
	if idx == -1 {
		return false
	}
	// Extract everything after the tag
	after := strings.TrimSpace(line[idx+len(tag):])

	// gosast:ignore  (no specific rule → suppress all)
	if after == "" || strings.HasPrefix(after, "*/") || strings.HasPrefix(after, "\n") {
		return true
	}

	// gosast:ignore[RULE-ID-1,RULE-ID-2] or gosast:ignore RULE-ID
	after = strings.TrimPrefix(after, "[")
	after = strings.TrimSuffix(after, "]")
	after = strings.TrimSuffix(after, "*/")
	after = strings.TrimSpace(after)

	ids := strings.Split(after, ",")
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if strings.EqualFold(id, ruleID) || id == "*" || id == "" {
			return true
		}
	}
	return false
}

// extractReason returns the suppression reason from the annotation.
func extractReason(line, tag string) string {
	idx := strings.Index(line, tag)
	if idx == -1 {
		return "suppressed by annotation"
	}
	after := strings.TrimSpace(line[idx+len(tag):])
	after = strings.TrimPrefix(after, "[")
	after = strings.TrimSuffix(after, "]")
	after = strings.TrimSuffix(after, "*/")
	after = strings.TrimSpace(after)
	if after == "" {
		return "suppressed by annotation"
	}
	return after
}

// buildResult constructs a ScanResult from the accumulated findings.
func buildResult(findings []finding.Finding, root string) *finding.ScanResult {
	return &finding.ScanResult{
		Root:     root,
		Findings: findings,
	}
}
