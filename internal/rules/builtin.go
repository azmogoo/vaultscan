package rules

import (
	"encoding/base64"
	"strings"
)

// DefaultRules returns the built-in secret detection catalog.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID:       "aws-access-key",
			Name:     "aws access key id",
			Severity: Critical,
			Pattern:  newRegexPattern(`AKIA[0-9A-Z]{16}`),
		},
		{
			ID:       "aws-secret-key",
			Name:     "aws secret access key",
			Severity: Critical,
			Pattern:  newRegexPattern(`(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?`),
			Validate: validateAWSSecret,
		},
		{
			ID:       "github-pat",
			Name:     "github personal access token",
			Severity: Critical,
			Pattern:  newRegexPattern(`ghp_[A-Za-z0-9]{36,}`),
		},
		{
			ID:       "github-oauth",
			Name:     "github oauth token",
			Severity: High,
			Pattern:  newRegexPattern(`gho_[A-Za-z0-9]{36,}`),
		},
		{
			ID:       "gitlab-pat",
			Name:     "gitlab personal access token",
			Severity: High,
			Pattern:  newRegexPattern(`glpat-[A-Za-z0-9\-_]{20,}`),
		},
		{
			ID:       "slack-token",
			Name:     "slack token",
			Severity: High,
			Pattern:  newRegexPattern(`xox[baprs]-[0-9A-Za-z\-]{10,}`),
		},
		{
			ID:       "stripe-key",
			Name:     "stripe api key",
			Severity: Critical,
			Pattern:  newRegexPattern(`sk_(live|test)_[0-9a-zA-Z]{24,}`),
		},
		{
			ID:       "private-key",
			Name:     "private key block",
			Severity: Critical,
			Pattern:  newRegexPattern(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`),
		},
		{
			ID:       "jwt",
			Name:     "json web token",
			Severity: Medium,
			Pattern:  newRegexPattern(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
			Validate: validateJWT,
		},
		{
			ID:       "generic-api-key",
			Name:     "generic api key assignment",
			Severity: Medium,
			Pattern:  newRegexPattern(`(?i)(api[_-]?key|apikey|secret[_-]?key)\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{16,})['"]`),
		},
		{
			ID:       "database-url",
			Name:     "database connection string",
			Severity: High,
			Pattern:  newRegexPattern(`(?i)(postgres|mysql|mongodb(\+srv)?)://[^\s'"]+`),
		},
		{
			ID:       "high-entropy-assignment",
			Name:     "high entropy literal",
			Severity: Low,
			Pattern:  newRegexPattern(`['"]([A-Za-z0-9+/=]{32,})['"]`),
			Validate: func(s string) bool {
				s = strings.Trim(s, `"'`)
				return len(s) >= 32
			},
		},
	}
}

func validateAWSSecret(s string) bool {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '=' || r == ':' || r == '"' || r == '\''
	})
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if len(p) == 40 {
			return true
		}
	}
	return false
}

func validateJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if _, err := base64.RawURLEncoding.DecodeString(part); err != nil {
			if _, err2 := base64.URLEncoding.DecodeString(part); err2 != nil {
				return false
			}
		}
	}
	return true
}
