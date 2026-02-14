package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/azmogoo/vaultscan/internal/rules"
	"github.com/azmogoo/vaultscan/internal/scanner"
)

// Format selects output encoding.
type Format string

const (
	Text Format = "text"
	JSON Format = "json"
	SARIF Format = "sarif"
)

// Write renders scan results to w.
func Write(w io.Writer, format Format, res *scanner.Result) error {
	switch format {
	case JSON:
		return writeJSON(w, res)
	case SARIF:
		return writeSARIF(w, res)
	default:
		return writeText(w, res)
	}
}

func writeText(w io.Writer, res *scanner.Result) error {
	if len(res.Findings) == 0 {
		fmt.Fprintf(w, "no secrets found (%d files scanned)\n", res.Scanned)
		return nil
	}
	for _, f := range res.Findings {
		for _, m := range f.Matches {
			fmt.Fprintf(w, "%s:%d:%d [%s] %s (%s)\n",
				f.Path, m.Line, m.Column, m.Severity, m.RuleName, m.Redacted)
		}
	}
	fmt.Fprintf(w, "\n%d findings in %d files (%d scanned)\n",
		countMatches(res), len(res.Findings), res.Scanned)
	return nil
}

func writeJSON(w io.Writer, res *scanner.Result) error {
	payload := struct {
		Scanned  int           `json:"scanned"`
		Skipped  int           `json:"skipped"`
		Findings []jsonFinding `json:"findings"`
	}{
		Scanned: res.Scanned,
		Skipped: res.Skipped,
	}
	for _, f := range res.Findings {
		jf := jsonFinding{Path: f.Path}
		for _, m := range f.Matches {
			jf.Matches = append(jf.Matches, jsonMatch{
				RuleID:   m.RuleID,
				RuleName: m.RuleName,
				Severity: string(m.Severity),
				Line:     m.Line,
				Column:   m.Column,
				Redacted: m.Redacted,
			})
		}
		payload.Findings = append(payload.Findings, jf)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

type jsonFinding struct {
	Path    string      `json:"path"`
	Matches []jsonMatch `json:"matches"`
}

type jsonMatch struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Severity string `json:"severity"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Redacted string `json:"redacted"`
}

func countMatches(res *scanner.Result) int {
	n := 0
	for _, f := range res.Findings {
		n += len(f.Matches)
	}
	return n
}

// ExitCode returns 1 when critical or high findings exist.
func ExitCode(res *scanner.Result) int {
	for _, f := range res.Findings {
		for _, m := range f.Matches {
			if m.Severity == rules.Critical || m.Severity == rules.High {
				return 1
			}
		}
	}
	return 0
}
