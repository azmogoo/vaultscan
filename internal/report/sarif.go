package report

import (
	"encoding/json"
	"io"

	"github.com/azmogoo/vaultscan/internal/rules"
	"github.com/azmogoo/vaultscan/internal/scanner"
)

type sarifDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string      `json:"id"`
	Name                 string      `json:"name"`
	ShortDescription     sarifText   `json:"shortDescription"`
	DefaultConfiguration sarifConfig `json:"defaultConfiguration"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

func writeSARIF(w io.Writer, res *scanner.Result) error {
	doc := sarifDocument{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:    "vaultscan",
				Version: "0.1.0",
				Rules:   buildSARIFRules(res),
			}},
			Results: buildSARIFResults(res),
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func buildSARIFRules(res *scanner.Result) []sarifRule {
	seen := map[string]sarifRule{}
	for _, f := range res.Findings {
		for _, m := range f.Matches {
			if _, ok := seen[m.RuleID]; ok {
				continue
			}
			seen[m.RuleID] = sarifRule{
				ID:   m.RuleID,
				Name: m.RuleName,
				ShortDescription: sarifText{Text: m.RuleName},
				DefaultConfiguration: sarifConfig{
				 Level: severityToLevel(m.Severity),
				},
			}
		}
	}
	out := make([]sarifRule, 0, len(seen))
	for _, r := range seen {
		out = append(out, r)
	}
	return out
}

func buildSARIFResults(res *scanner.Result) []sarifResult {
	var out []sarifResult
	for _, f := range res.Findings {
		for _, m := range f.Matches {
			out = append(out, sarifResult{
				RuleID: m.RuleID,
				Level:  severityToLevel(m.Severity),
				Message: sarifText{
					Text: m.RuleName + " detected",
				},
				Locations: []sarifLocation{{
					PhysicalLocation: sarifPhysical{
						ArtifactLocation: sarifArtifact{URI: f.Path},
						Region: sarifRegion{
							StartLine:   m.Line,
							StartColumn: m.Column,
						},
					},
				}},
			})
		}
	}
	return out
}

func severityToLevel(sev rules.Severity) string {
	switch sev {
	case rules.Critical, rules.High:
		return "error"
	case rules.Medium:
		return "warning"
	default:
		return "note"
	}
}
