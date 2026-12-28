package scim_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/faustbrian/go-scim"
)

// TestParseFilterRefusesEachMalformedExpression refuses each lexical,
// grammatical and path defect of the public filter parser with 400
// invalidFilter.
func TestParseFilterRefusesEachMalformedExpression(t *testing.T) {
	limits := scim.DefaultLimits()
	bad := limits
	bad.PageDefault = 0
	shallow, few := limits, limits
	shallow.FilterDepth, few.FilterNodes = 2, 2
	deep := strings.Repeat("name.", limits.ResourceDepth) + "givenName"
	for name, tc := range map[string]struct {
		expression string
		limits     scim.Limits
	}{
		"invalid limits":                {`userName pr`, bad},
		"unterminated string":           {`userName eq "abc`, limits},
		"trailing escape":               {`userName eq "abc\`, limits},
		"invalid string escape":         {`userName eq "\x"`, limits},
		"string over StringBytes":       {`userName eq "` + strings.Repeat("a", limits.StringBytes+1) + `"`, limits},
		"stray bracket":                 {`userName eq ]`, limits},
		"capitalized true":              {`active eq True`, limits},
		"capitalized null":              {`title eq Null`, limits},
		"malformed number":              {`meta.version eq 1.2.3`, limits},
		"number with leading zero":      {`x eq 01`, limits},
		"not without parenthesis":       {`not userName pr`, limits},
		"unclosed not":                  {`not (userName pr`, limits},
		"unclosed group":                {`(userName pr`, limits},
		"literal as attribute":          {`"userName" pr`, limits},
		"selector on a scalar":          {`userName[value pr]`, limits},
		"attribute without op":          {`userName`, limits},
		"operator glued to path":        {`userName"x"`, limits},
		"extension in a selector":       {`emails[urn:ietf:params:scim:schemas:core:2.0:User:userName pr]`, limits},
		"path deeper than allowed":      {deep + ` pr`, limits},
		"lone minus sign":               {`meta.version eq -`, limits},
		"right operand a literal":       {`userName pr or "x"`, limits},
		"not ( at the end":              {`not (`, limits},
		"nested past FilterDepth":       {`((userName pr))`, shallow},
		"more nodes than FilterNodes":   {`userName pr or displayName pr`, few},
		"complex attribute compared":    {`name eq "x"`, limits},
		"dateTime compared to a number": {`meta.created eq 1`, limits},
		"unparsable dateTime":           {`meta.created eq "yesterday"`, limits},
		"dateTime substring":            {`meta.created co "2026"`, limits},
		"string compared to a number":   {`displayName eq 1`, limits},
	} {
		filter, err := scim.ParseFilter(tc.expression, nil, tc.limits)
		if filter.Operator() != "" {
			t.Fatal("a refused filter kept a tree", name)
		}
		requireSCIMError(t, err, 400, "invalidFilter", "a malformed filter was misclassified: "+name)
	}
}

// TestParseFilterRefusesAFractionalInteger refuses a fractional literal for
// an integer extension attribute and admits an integral one.
func TestParseFilterRefusesAFractionalInteger(t *testing.T) {
	rank := extensionURN + ":rank"
	if _, err := scim.ParseFilter(rank+` eq 2`, profileExtension(), scim.DefaultLimits()); err != nil {
		t.Fatal("an integral literal was refused", err)
	}
	_, err := scim.ParseFilter(rank+` eq 1.5`, profileExtension(), scim.DefaultLimits())
	requireSCIMError(t, err, 400, "invalidFilter", "a fractional integer literal was admitted")
}

// TestFilterAccessorsExposeTheParsedTree exposes the operator, children,
// canonical path and comparison value of a parsed tree, and empty values for
// the zero Filter.
func TestFilterAccessorsExposeTheParsedTree(t *testing.T) {
	var zero scim.Filter
	if zero.Operator() != "" || zero.Children() != nil || zero.AttributePath() != "" || zero.ComparisonValue() != nil {
		t.Fatal("the zero Filter exposed a tree")
	}
	f, err := scim.ParseFilter(`userName eq "alice" or not (meta.version pr)`, nil, scim.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	children := f.Children()
	if f.Operator() != "or" || len(children) != 2 {
		t.Fatal("the root operator or children changed", f.Operator(), len(children))
	}
	left, right := children[0], children[1]
	if left.Operator() != "eq" || left.AttributePath() != "userName" || left.ComparisonValue() != "alice" || len(left.Children()) != 0 {
		t.Fatal("the comparison node changed", left.Operator(), left.AttributePath(), left.ComparisonValue())
	}
	if right.Operator() != "not" || len(right.Children()) != 1 || right.Children()[0].Operator() != "pr" || right.Children()[0].AttributePath() != "meta.version" {
		t.Fatal("the negation node changed", right.Operator())
	}
	extension := []scim.Schema{{ID: "urn:example:scim:n", Name: "N", Attributes: []scim.Attribute{{Name: "x", Type: "decimal", Mutability: "readWrite", Returned: "default", Uniqueness: "none"}}}}
	n, err := scim.ParseFilter(`urn:example:scim:n:x eq -1.5e2`, extension, scim.DefaultLimits())
	if err != nil || n.ComparisonValue() != json.Number("-1.5e2") || n.AttributePath() != "urn:example:scim:n:x" {
		t.Fatal("a number literal or extension path changed", n.ComparisonValue(), n.AttributePath(), err)
	}
}
