package scim

import (
	"encoding/json"
	"errors"
	"testing"
)

// TestEncodedSizeMatchesEncodingJSONAtTheExactBudget proves the budgeted
// size of every supported shape equals encoding/json's output length, that
// exactly that budget is admitted and every smaller budget is refused with
// 400 tooMany.
func TestEncodedSizeMatchesEncodingJSONAtTheExactBudget(t *testing.T) {
	attributes := []Attribute{{Name: "emails", Type: "complex", MultiValued: true, Mutability: "readWrite", Returned: "default", Uniqueness: "none", SubAttributes: []Attribute{{Name: "type", Type: "string", Mutability: "readWrite", Returned: "default", Uniqueness: "none", CanonicalValues: []string{"work", "home"}}}}, {Name: "manager", Type: "reference", Mutability: "readWrite", Returned: "default", Uniqueness: "none", ReferenceTypes: []string{"User"}}}
	for name, tc := range map[string]struct {
		value any
		wire  any
	}{
		"nil map":           {map[string]any(nil), map[string]any(nil)},
		"nil array":         {[]any(nil), []any(nil)},
		"nil strings":       {[]string(nil), []string(nil)},
		"nil attributes":    {[]Attribute(nil), []Attribute(nil)},
		"strings":           {[]string{"a<b", "c\"d"}, []string{"a<b", "c\"d"}},
		"attributes":        {attributes, attributes},
		"nested values":     {map[string]any{"a": []any{true, false, nil, 7, json.Number("1.5"), "x"}, "b": map[string]any{}}, map[string]any{"a": []any{true, false, nil, 7, json.Number("1.5"), "x"}, "b": map[string]any{}}},
		"prospective patch": {patchConcat{before: []any{"a", 1}, added: []any{map[string]any{"v": "b"}}}, []any{"a", 1, map[string]any{"v": "b"}}},
	} {
		want, err := json.Marshal(tc.wire)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := encodedSize(tc.value, len(want)); err != nil || got != len(want) {
			t.Fatal("the budgeted size differs from encoding/json", name, got, len(want), err)
		}
		// Every smaller budget is refused, wherever the encoding runs out.
		for budget := range len(want) {
			_, err = encodedSize(tc.value, budget)
			var typed *Error
			if !errors.As(err, &typed) || typed.StatusCode() != 400 || typed.SCIMType() != "tooMany" {
				t.Fatal("a budget under the exact size was admitted", name, budget, err)
			}
		}
	}
}

// TestEncodedSizeRefusesUnsupportedAndUnboundedValues refuses a negative
// budget, nesting deeper than 64 and a shape it does not own.
func TestEncodedSizeRefusesUnsupportedAndUnboundedValues(t *testing.T) {
	var deep any = "leaf"
	for range 64 {
		deep = []any{deep}
	}
	for name, tc := range map[string]struct {
		value   any
		maximum int
	}{
		"negative budget":   {"x", -1},
		"nesting over 64":   {deep, 1 << 20},
		"unsupported shape": {struct{}{}, 1 << 20},
		"float64":           {1.5, 1 << 20},
	} {
		_, err := encodedSize(tc.value, tc.maximum)
		var typed *Error
		if !errors.As(err, &typed) || typed.StatusCode() != 400 || typed.SCIMType() != "tooMany" {
			t.Fatal("an unsupported or unbounded value was sized", name, err)
		}
	}
}
