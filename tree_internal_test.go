package scim

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func requireInvalidValue(t *testing.T, err error, what string) {
	t.Helper()
	var typed *Error
	if !errors.As(err, &typed) || typed.StatusCode() != 400 || typed.SCIMType() != "invalidValue" {
		t.Fatal(what, err)
	}
}

// TestCheckTreeRefusesEachUnboundedShape admits a bounded resource tree and
// refuses each depth, cardinality, key, string, number and type breach with
// 400 invalidValue. Leaves are admitted values (strings), so each row is
// refused only by the check it names.
func TestCheckTreeRefusesEachUnboundedShape(t *testing.T) {
	l := DefaultLimits()
	l.ResourceDepth, l.ResourceAttributes, l.StringBytes, l.BodyBytes = 3, 4, 8, 64
	if err := checkTree(map[string]any{"a": []any{"x", json.Number("1"), true, nil}}, l); err != nil {
		t.Fatal("a bounded tree was refused", err)
	}
	deep := map[string]any{"a": map[string]any{"b": map[string]any{"c": "x"}}}
	for name, value := range map[string]any{
		"deeper than ResourceDepth":        deep,
		"object over ResourceAttributes":   map[string]any{"a": "x", "b": "x", "c": "x", "d": "x", "e": "x"},
		"attributes summed over the limit": map[string]any{"a": map[string]any{"b": "x", "c": "x"}, "d": map[string]any{"e": "x"}},
		"case-folded duplicate key":        map[string]any{"name": "x", "NAME": "y"},
		"key over StringBytes":             map[string]any{strings.Repeat("k", 9): "x"},
		"array over ResourceAttributes":    map[string]any{"a": []any{"1", "2", "3", "4", "5"}},
		"prospective array over the limit": map[string]any{"a": patchConcat{before: []any{"1", "2", "3"}, added: []any{"4", "5"}}},
		"prospective element too deep":     map[string]any{"a": patchConcat{added: []any{map[string]any{"b": map[string]any{"c": "x"}}}}},
		"string over StringBytes":          map[string]any{"a": strings.Repeat("s", 9)},
		"invalid UTF-8 string":             map[string]any{"a": "\xff"},
		"unbounded number":                 map[string]any{"a": json.Number("1e999")},
		"unsupported value type":           map[string]any{"a": 1.5},
		"content over BodyBytes":           map[string]any{"a": []any{"12345678", "12345678", "12345678", "12345678"}, "b": []any{"12345678", "12345678", "12345678", "12345678"}},
	} {
		requireInvalidValue(t, checkTree(value, l), "an unbounded tree was admitted: "+name)
	}
}

// TestCheckWritableBoundsSchemasAndExternalID refuses a mapper result with
// too many schemas, an oversized schema URI or an oversized externalId.
func TestCheckWritableBoundsSchemasAndExternalID(t *testing.T) {
	l := DefaultLimits()
	l.ResourceAttributes, l.StringBytes = 2, 16
	if err := checkWritable(WritableResource{Schemas: []string{"urn:a"}, ExternalID: "e", Attributes: map[string]any{"a": "x"}}, l); err != nil {
		t.Fatal("a bounded writable resource was refused", err)
	}
	for name, w := range map[string]WritableResource{
		"too many schemas":     {Schemas: []string{"urn:a", "urn:b", "urn:c"}},
		"oversized schema URI": {Schemas: []string{"urn:" + strings.Repeat("s", 16)}},
		"oversized externalId": {ExternalID: strings.Repeat("e", 17)},
	} {
		requireInvalidValue(t, checkWritable(w, l), "an unbounded writable resource was admitted: "+name)
	}
}
