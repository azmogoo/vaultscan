package entropy

import "testing"

func TestShannonEmpty(t *testing.T) {
	if Score("") != 0 {
		t.Fatal("expected zero entropy for empty input")
	}
}

func TestHighEntropyToken(t *testing.T) {
	token := "a8f5f167f44f4964e6c998dee827110c"
	if !IsHighEntropy(token) {
		t.Fatal("expected high entropy token to match")
	}
}

func TestLowEntropyToken(t *testing.T) {
	if IsHighEntropy("password123") {
		t.Fatal("expected low entropy token to be rejected")
	}
}
