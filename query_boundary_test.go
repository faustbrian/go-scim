package scim_test

import (
	"strings"
	"testing"

	"github.com/faustbrian/go-scim"
)

// TestListQueryRefusesEachInvalidSelection refuses each list query defect
// with 400 invalidValue: oversized or conflicting attribute selections, an
// unknown sort order, a complex sort key without a value sub-attribute and
// a repeated attribute.
func TestListQueryRefusesEachInvalidSelection(t *testing.T) {
	f := newProtocolFixture(t)
	// A valid name padded past BodyBytes: TrimSpace would admit it, so only
	// the size guard can refuse it.
	oversized := "userName" + strings.Repeat(" ", scim.DefaultLimits().BodyBytes)
	for name, q := range map[string]scim.Query{
		"oversized attributes":          {Attributes: oversized},
		"oversized excluded attributes": {ExcludedAttributes: oversized},
		"attributes and excluded":       {Attributes: "userName", ExcludedAttributes: "displayName"},
		"unknown sort order":            {SortOrder: "upward"},
		"complex sort without value":    {SortBy: "name"},
		"repeated attribute":            {Attributes: "userName,userName"},
	} {
		if err := f.deny(t, scim.Request{Operation: scim.UserList, Query: q}, 400, "invalidValue"); err == nil {
			t.Fatal("an invalid list query was admitted", name)
		}
	}
}

// TestSearchRequestRefusesEachInvalidMember refuses each SearchRequest member
// of the wrong type or shape with 400 invalidValue, and an unknown member
// with 400 invalidSyntax.
func TestSearchRequestRefusesEachInvalidMember(t *testing.T) {
	f := newProtocolFixture(t)
	for name, tc := range map[string]struct{ member, scimType string }{
		"numeric filter":         {`"filter":1`, "invalidValue"},
		"string count":           {`"count":"1"`, "invalidValue"},
		"fractional start index": {`"startIndex":1.5`, "invalidValue"},
		"attributes not a list":  {`"attributes":"userName"`, "invalidValue"},
		"non-string attribute":   {`"attributes":[1]`, "invalidValue"},
		"comma in attribute":     {`"attributes":["userName,displayName"]`, "invalidValue"},
		"unknown member":         {`"page":1`, "invalidSyntax"},
	} {
		body := `{"schemas":["` + searchURN + `"],` + tc.member + `}`
		if err := f.deny(t, scim.Request{Operation: scim.UserSearch, Body: []byte(body)}, 400, tc.scimType); err == nil {
			t.Fatal("an invalid search member was admitted", name)
		}
	}
}
