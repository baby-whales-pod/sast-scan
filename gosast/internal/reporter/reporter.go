// Package reporter provides output format implementations for scan results.
package reporter

import (
	"fmt"
	"io"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

// Reporter writes a scan result in a specific format.
type Reporter interface {
	Format() string
	Write(w io.Writer, result *finding.ScanResult) error
}

// ForFormat returns a Reporter for the given format name.
// Supported: sarif, json, text, junit.
func ForFormat(name string) (Reporter, error) {
	switch name {
	case "sarif":
		return &sarifReporter{}, nil
	case "json":
		return &jsonReporter{}, nil
	case "text", "":
		return &TextReporter{}, nil
	case "junit":
		return &junitReporter{}, nil
	}
	return nil, fmt.Errorf("reporter: unknown format %q (sarif|json|text|junit)", name)
}
