package reporter

import (
	"encoding/xml"
	"fmt"
	"io"
	"time"

	"github.com/baby-whales-pod/sast-scan/pkg/finding"
)

type junitReporter struct{}

func (r *junitReporter) Format() string { return "junit" }

func (r *junitReporter) Write(w io.Writer, result *finding.ScanResult) error {
	type failure struct {
		Message string `xml:"message,attr"`
		Type    string `xml:"type,attr"`
		Content string `xml:",chardata"`
	}
	type testCase struct {
		Name      string   `xml:"name,attr"`
		Classname string   `xml:"classname,attr"`
		Time      string   `xml:"time,attr"`
		Failure   *failure `xml:"failure,omitempty"`
	}
	type testSuite struct {
		XMLName   xml.Name   `xml:"testsuite"`
		Name      string     `xml:"name,attr"`
		Tests     int        `xml:"tests,attr"`
		Failures  int        `xml:"failures,attr"`
		Timestamp string     `xml:"timestamp,attr"`
		Cases     []testCase `xml:"testcase"`
	}
	type testSuites struct {
		XMLName  xml.Name    `xml:"testsuites"`
		Name     string      `xml:"name,attr"`
		Tests    int         `xml:"tests,attr"`
		Failures int         `xml:"failures,attr"`
		Suites   []testSuite `xml:"testsuite"`
	}

	// Group active findings by file
	byFile := make(map[string][]finding.Finding)
	for _, f := range result.Findings {
		if !f.Suppressed {
			byFile[f.Location.File] = append(byFile[f.Location.File], f)
		}
	}

	suites := testSuites{Name: "GoSAST"}
	ts := result.StartedAt
	if ts.IsZero() {
		ts = time.Now()
	}

	for file, findings := range byFile {
		suite := testSuite{
			Name:      file,
			Timestamp: ts.Format(time.RFC3339),
		}
		for _, f := range findings {
			tc := testCase{
				Name:      fmt.Sprintf("%s at line %d", f.RuleID, f.Location.StartLine),
				Classname: file,
				Time:      "0",
				Failure: &failure{
					Message: f.Message,
					Type:    string(f.Severity),
					Content: fmt.Sprintf("%s:%d — %s", f.Location.File, f.Location.StartLine, f.Message),
				},
			}
			suite.Cases = append(suite.Cases, tc)
			suite.Tests++
			suite.Failures++
		}
		suites.Suites = append(suites.Suites, suite)
		suites.Tests += suite.Tests
		suites.Failures += suite.Failures
	}

	fmt.Fprintln(w, `<?xml version="1.0" encoding="UTF-8"?>`)
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(suites); err != nil {
		return fmt.Errorf("junit reporter: %w", err)
	}
	return nil
}
