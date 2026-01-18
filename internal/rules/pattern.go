package rules

import (
	"regexp"
	"strings"
)

type regexPattern struct {
	re *regexp.Regexp
}

func newRegexPattern(expr string) *regexPattern {
	return &regexPattern{re: regexp.MustCompile(expr)}
}

func (p *regexPattern) Find(line string, lineNum int) []Match {
	var out []Match
	for _, loc := range p.re.FindAllStringIndex(line, -1) {
		snippet := line[loc[0]:loc[1]]
		out = append(out, Match{
			Line:     lineNum,
			Column:   loc[0] + 1,
			Snippet:  snippet,
			Redacted: redact(snippet),
		})
	}
	return out
}

func redact(s string) string {
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
}
