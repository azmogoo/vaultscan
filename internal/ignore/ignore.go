package ignore

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// Matcher skips paths based on .vaultscanignore patterns.
type Matcher struct {
	patterns []string
}

func Load(path string) (*Matcher, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &Matcher{}, nil
		}
		return nil, err
	}
	defer f.Close()

	var patterns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}
	return &Matcher{patterns: patterns}, sc.Err()
}

func (m *Matcher) Skip(path string) bool {
	base := filepath.Base(path)
	for _, p := range m.patterns {
		if matched, _ := filepath.Match(p, base); matched {
			return true
		}
		if strings.Contains(path, p) {
			return true
		}
	}
	return false
}
