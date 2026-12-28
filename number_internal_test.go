package scim

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestBoundedNumberAdmitsOnlyBoundedJSONNumbers admits bounded JSON numbers
// and refuses empty, oversized, out-of-range exponent, non-JSON spellings.
func TestBoundedNumberAdmitsOnlyBoundedJSONNumbers(t *testing.T) {
	for _, text := range []string{"0", "-1", "1.5", "2e308", "-3E-308"} {
		if !boundedNumber(json.Number(text)) {
			t.Fatal("a bounded number was refused", text)
		}
	}
	for _, text := range []string{"", strings.Repeat("1", 129), "1e309", "1e-309", "1ex", "+1", ".5", "1.", "--1", "01"} {
		if boundedNumber(json.Number(text)) {
			t.Fatal("an unbounded or non-JSON number was admitted", text)
		}
	}
}
