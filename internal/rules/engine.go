package rules

import "github.com/azmogoo/vaultscan/internal/entropy"

// Severity ranks findings from informational to critical.
type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Match holds a single rule hit inside a file.
type Match struct {
	RuleID   string
	RuleName string
	Severity Severity
	Line     int
	Column   int
	Snippet  string
	Redacted string
}

// Rule describes a secret detection pattern.
type Rule struct {
	ID       string
	Name     string
	Severity Severity
	Pattern  Pattern
	Validate func(string) bool
}

// Pattern finds candidate strings in line-oriented text.
type Pattern interface {
	Find(line string, lineNum int) []Match
}

// Engine runs registered rules against file content.
type Engine struct {
	rules []Rule
}

func NewEngine(rules []Rule) *Engine {
	return &Engine{rules: rules}
}

func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	copy(out, e.rules)
	return out
}

func (e *Engine) ScanLines(path string, lines []string) []Match {
	var matches []Match
	for lineNum, line := range lines {
		for _, rule := range e.rules {
			hits := rule.Pattern.Find(line, lineNum+1)
			for i := range hits {
				hits[i].RuleID = rule.ID
				hits[i].RuleName = rule.Name
				hits[i].Severity = rule.Severity
				if rule.Validate != nil && !rule.Validate(hits[i].Snippet) {
					continue
				}
				if entropy.IsHighEntropy(hits[i].Snippet) {
					hits[i].Severity = bump(hits[i].Severity)
				}
				matches = append(matches, hits[i])
			}
		}
	}
	_ = path
	return matches
}

func bump(s Severity) Severity {
	switch s {
	case Info:
		return Low
	case Low:
		return Medium
	case Medium:
		return High
	default:
		return s
	}
}
