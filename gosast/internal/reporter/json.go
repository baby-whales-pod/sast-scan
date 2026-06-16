package reporter

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

type jsonReporter struct{}

func (r *jsonReporter) Format() string { return "json" }

func (r *jsonReporter) Write(w io.Writer, result *finding.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		return fmt.Errorf("json reporter: %w", err)
	}
	return nil
}
