package scanner

import (
	"bufio"
	"os"
	"strings"

	"github.com/azmogoo/vaultscan/internal/ignore"
	"github.com/azmogoo/vaultscan/internal/rules"
	"github.com/azmogoo/vaultscan/internal/walker"
)

// Finding groups a file path with rule matches.
type Finding struct {
	Path    string
	Matches []rules.Match
}

// Config drives a scan run.
type Config struct {
	Root        string
	Walker      walker.Options
	Engine      *rules.Engine
	Ignore      *ignore.Matcher
	OnlyRules   map[string]struct{}
	MinSeverity rules.Severity
}

// Result aggregates scan output.
type Result struct {
	Findings []Finding
	Scanned  int
	Skipped  int
}

var severityRank = map[rules.Severity]int{
	rules.Info:     0,
	rules.Low:      1,
	rules.Medium:   2,
	rules.High:     3,
	rules.Critical: 4,
}

// Run executes a filesystem scan from root.
func Run(cfg Config) (*Result, error) {
	skip := func(path string) bool {
		if cfg.Ignore == nil {
			return false
		}
		return cfg.Ignore.Skip(path)
	}

	files, err := walker.Walk(cfg.Root, cfg.Walker, skip)
	if err != nil {
		return nil, err
	}

	res := &Result{}
	for _, file := range files {
		if skip(file.Path) {
			res.Skipped++
			continue
		}
		matches, err := scanFile(cfg, file.Path)
		if err != nil {
			res.Skipped++
			continue
		}
		res.Scanned++
		if len(matches) > 0 {
			res.Findings = append(res.Findings, Finding{Path: file.Path, Matches: matches})
		}
	}
	return res, nil
}

func scanFile(cfg Config, path string) ([]rules.Match, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	raw := cfg.Engine.ScanLines(path, lines)
	var filtered []rules.Match
	for _, m := range raw {
		if cfg.OnlyRules != nil {
			if _, ok := cfg.OnlyRules[m.RuleID]; !ok {
				continue
			}
		}
		if severityRank[m.Severity] < severityRank[cfg.MinSeverity] {
			continue
		}
		filtered = append(filtered, m)
	}
	return filtered, nil
}

// ParseSeverity converts user input to a severity floor.
func ParseSeverity(s string) rules.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return rules.Info
	case "low":
		return rules.Low
	case "medium":
		return rules.Medium
	case "high":
		return rules.High
	case "critical":
		return rules.Critical
	default:
		return rules.Low
	}
}
