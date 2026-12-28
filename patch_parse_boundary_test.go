package scim_test

import (
	"testing"

	"github.com/faustbrian/go-scim"
)

func profileExtension() []scim.Schema {
	var c scim.Config
	extensionConfig(&c)
	return c.Extensions
}

// deviceExtension declares a multi-valued complex attribute with a
// write-only, never-returned sub-attribute.
func deviceExtension() []scim.Schema {
	member := func(name, mutability, returned string) scim.Attribute {
		return scim.Attribute{Name: name, Type: "string", Mutability: mutability, Returned: returned, Uniqueness: "none"}
	}
	devices := scim.Attribute{Name: "devices", Type: "complex", MultiValued: true, Mutability: "readWrite", Returned: "default", Uniqueness: "none", SubAttributes: []scim.Attribute{member("value", "readWrite", "default"), member("secret", "writeOnly", "never")}}
	return []scim.Schema{{ID: "urn:example:scim:devices", Name: "Devices", Attributes: []scim.Attribute{devices}}}
}

// TestParsePatchRefusesEachMalformedOperation drives every parser refusal of
// the public PatchOp parser and asserts its exact status and type.
func TestParsePatchRefusesEachMalformedOperation(t *testing.T) {
	limits := scim.DefaultLimits()
	envelope := func(operations string) []byte { return []byte(patchBody(operations)) }
	bad := limits
	bad.PageDefault = 0
	for name, tc := range map[string]struct {
		body       []byte
		limits     scim.Limits
		extensions []scim.Schema
		scimType   string
	}{
		"invalid limits":                       {envelope(`{"op":"remove","path":"displayName"}`), bad, nil, "invalidValue"},
		"malformed body":                       {[]byte(`{"schemas":`), limits, nil, "invalidValue"},
		"foreign envelope member":              {[]byte(`{"schemas":["` + patchURN + `"],"Operations":[{"op":"remove","path":"displayName"}],"x":1}`), limits, nil, "invalidValue"},
		"no Operations":                        {[]byte(`{"schemas":["` + patchURN + `"]}`), limits, nil, "invalidValue"},
		"operation not an object":              {envelope(`1`), limits, nil, "invalidValue"},
		"foreign operation member":             {envelope(`{"op":"remove","path":"displayName","from":"x"}`), limits, nil, "invalidValue"},
		"empty path":                           {envelope(`{"op":"add","path":"","value":"x"}`), limits, nil, "invalidPath"},
		"remove with a value":                  {envelope(`{"op":"remove","path":"displayName","value":"x"}`), limits, nil, "invalidValue"},
		"pathless value not object":            {envelope(`{"op":"add","value":"x"}`), limits, nil, "invalidValue"},
		"pathless empty object":                {envelope(`{"op":"add","value":{}}`), limits, nil, "invalidValue"},
		"pathless flat extension":              {envelope(`{"op":"add","value":{"` + extensionURN + `":"flat"}}`), limits, profileExtension(), "invalidValue"},
		"pathless write-only member":           {envelope(`{"op":"add","value":{"` + extensionURN + `":{"secret":"x"}}}`), limits, profileExtension(), "mutability"},
		"pathless unknown attribute":           {envelope(`{"op":"add","value":{"unknownAttribute":"x"}}`), limits, nil, "invalidPath"},
		"pathless password":                    {envelope(`{"op":"add","value":{"password":"x"}}`), limits, nil, "mutability"},
		"pathless unknown sub-attribute":       {envelope(`{"op":"add","value":{"name":{"bogus":"x"}}}`), limits, nil, "invalidValue"},
		"selector tail to a write-only member": {envelope(`{"op":"replace","path":"urn:example:scim:devices:devices[value eq \"a\"].secret","value":"x"}`), limits, deviceExtension(), "mutability"},
		"no schemas member":                    {[]byte(`{"Operations":[{"op":"remove","path":"displayName"}]}`), limits, nil, "invalidValue"},
		"selector tail without dot":            {envelope(`{"op":"replace","path":"emails[type eq \"work\"]value","value":"x"}`), limits, nil, "invalidPath"},
		"selector tail only a dot":             {envelope(`{"op":"replace","path":"emails[type eq \"work\"].","value":"x"}`), limits, nil, "invalidPath"},
	} {
		patch, err := scim.ParsePatch(tc.body, tc.extensions, tc.limits)
		if len(patch.Operations()) != 0 {
			t.Fatal("a refused patch kept operations", name)
		}
		requireSCIMError(t, err, 400, tc.scimType, "a malformed patch was misclassified: "+name)
	}
}

// TestPatchOperationsReturnsDetachedCopies returns the parsed operations in
// order, and mutating the returned values does not change the Patch.
func TestPatchOperationsReturnsDetachedCopies(t *testing.T) {
	patch, err := scim.ParsePatch([]byte(patchBody(`{"op":"add","path":"emails","value":[{"value":"a@example.test","type":"work"}]},{"op":"remove","path":"displayName"}`)), nil, scim.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	first := patch.Operations()
	if len(first) != 2 || first[0].Op != "add" || first[0].Path != "emails" || first[1].Op != "remove" || first[1].Path != "displayName" {
		t.Fatal("the parsed operations changed", first)
	}
	first[0].Value.([]any)[0].(map[string]any)["value"] = "changed@example.test"
	if got := patch.Operations()[0].Value.([]any)[0].(map[string]any)["value"]; got != "a@example.test" {
		t.Fatal("a returned operation shares its value with the Patch", got)
	}
}
