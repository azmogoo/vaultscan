package entropy

import (
	"math"
	"strings"
)

// shannon returns bits per byte for the input string.
func shannon(data string) float64 {
	if data == "" {
		return 0
	}

	freq := make(map[rune]int)
	for _, r := range data {
		freq[r]++
	}

	length := float64(len([]rune(data)))
	var entropy float64
	for _, count := range freq {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// suspicious reports whether a token looks randomly generated.
func suspicious(token string, minLen int, threshold float64) bool {
	token = strings.TrimSpace(token)
	if len(token) < minLen {
		return false
	}
	return shannon(token) >= threshold
}

// Score wraps shannon for external callers.
func Score(token string) float64 {
	return shannon(token)
}

// IsHighEntropy checks common secret-like entropy bounds.
func IsHighEntropy(token string) bool {
	return suspicious(token, 20, 4.2)
}
