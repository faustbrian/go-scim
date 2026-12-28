package scim_test

import (
	"strconv"
	"testing"

	"github.com/faustbrian/go-scim"
)

// TestExtensionSchemasRefuseEachUnsupportedShape refuses, through the public
// filter parser, every extension schema defect validateSchemas and the
// supported-shape rule name, and admits the base extension.
func TestExtensionSchemasRefuseEachUnsupportedShape(t *testing.T) {
	scalar := func(name string) scim.Attribute {
		return scim.Attribute{Name: name, Type: "string", Mutability: "readWrite", Returned: "default", Uniqueness: "none"}
	}
	complexOf := func(name string, multi bool, sub ...scim.Attribute) scim.Attribute {
		a := scalar(name)
		a.Type, a.MultiValued, a.SubAttributes = "complex", multi, sub
		return a
	}
	schema := func(attrs ...scim.Attribute) []scim.Schema {
		return []scim.Schema{{ID: "urn:example:scim:shape", Name: "Shape", Attributes: attrs}}
	}
	limits := scim.DefaultLimits()
	if _, err := scim.ParseFilter(`urn:example:scim:shape:note pr`, schema(scalar("note")), limits); err != nil {
		t.Fatal("the base extension was refused", err)
	}
	shallow := limits
	shallow.ResourceDepth = 1
	tooMany := make([]scim.Attribute, limits.ResourceAttributes+1)
	for i := range tooMany {
		tooMany[i] = scalar("a" + strconv.Itoa(i))
	}
	with := func(change func(*scim.Attribute)) scim.Attribute {
		a := scalar("note")
		change(&a)
		return a
	}
	for name, tc := range map[string]struct {
		extensions []scim.Schema
		limits     scim.Limits
	}{
		"name with a space":          {schema(scalar("bad name")), limits},
		"name starting with digit":   {schema(scalar("1note")), limits},
		"complex deeper than limit":  {schema(complexOf("outer", false, complexOf("inner", false, scalar("leaf")))), shallow},
		"more attributes than limit": {schema(tooMany...), limits},
		"repeated name":              {schema(scalar("note"), scalar("NOTE")), limits},
		"unknown type":               {schema(with(func(a *scim.Attribute) { a.Type = "uuid" })), limits},
		"unknown mutability":         {schema(with(func(a *scim.Attribute) { a.Mutability = "sometimes" })), limits},
		"unknown returned":           {schema(with(func(a *scim.Attribute) { a.Returned = "maybe" })), limits},
		"unknown uniqueness":         {schema(with(func(a *scim.Attribute) { a.Uniqueness = "global" })), limits},
		"scalar with sub-attributes": {schema(with(func(a *scim.Attribute) { a.SubAttributes = []scim.Attribute{scalar("x")} })), limits},
		"write-only but returned":    {schema(with(func(a *scim.Attribute) { a.Mutability = "writeOnly" })), limits},
		"reference types":            {schema(with(func(a *scim.Attribute) { a.Type, a.ReferenceTypes = "reference", []string{"User"} })), limits},
		"canonical values":           {schema(with(func(a *scim.Attribute) { a.CanonicalValues = []string{"x"} })), limits},
		"complex without members":    {schema(complexOf("empty", false)), limits},
		"server uniqueness":          {schema(with(func(a *scim.Attribute) { a.Uniqueness = "server" })), limits},
		"readable password":          {schema(with(func(a *scim.Attribute) { a.Name = "password" })), limits},
		"required read-only":         {schema(with(func(a *scim.Attribute) { a.Required, a.Mutability = true, "readOnly" })), limits},
		"immutable under multi":      {schema(complexOf("items", true, with(func(a *scim.Attribute) { a.Mutability = "immutable" }))), limits},
		"read-only deep under multi": {schema(complexOf("items", true, complexOf("inner", false, with(func(a *scim.Attribute) { a.Mutability = "readOnly" })))), limits},
		"fragment in schema ID":      {[]scim.Schema{{ID: "urn:example:scim:shape#x", Name: "Shape", Attributes: []scim.Attribute{scalar("note")}}}, limits},
	} {
		_, err := scim.ParseFilter(`userName pr`, tc.extensions, tc.limits)
		requireSCIMError(t, err, 400, "invalidFilter", "an unsupported extension schema was admitted: "+name)
	}
}
