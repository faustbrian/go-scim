package scim_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-scim"
)

// TestParseMappingPathBoundsTheCanonicalSpelling refuses a selector path
// whose canonical spelling outgrows PathBytes even though the raw spelling
// fits, and admits it when the canonical spelling fits.
func TestParseMappingPathBoundsTheCanonicalSpelling(t *testing.T) {
	raw := `emails[not(type pr)]`
	limits := scim.DefaultLimits()
	path, err := scim.ParseMappingPath(raw, nil, limits)
	if err != nil || path.String() != `emails[not (type pr)]` {
		t.Fatal("the canonical selector spelling changed", path.String(), err)
	}
	limits.PathBytes = len(raw)
	path, err = scim.ParseMappingPath(raw, nil, limits)
	var typed *scim.Error
	if path.String() != "" || !errors.As(err, &typed) || typed.StatusCode() != 400 || typed.SCIMType() != "invalidPath" {
		t.Fatal("a canonical path over PathBytes was admitted", path.String(), err)
	}
}

// TestPatchRefusesAResultOverTheBodyBudget refuses a PATCH whose own body
// fits but whose resulting resource would exceed BodyBytes, for a singular
// attribute and for a replaced multi-valued element, leaving the stored
// version unchanged.
func TestPatchRefusesAResultOverTheBodyBudget(t *testing.T) {
	f := configuredProtocolFixture(t, func(c *scim.Config) { c.Limits.BodyBytes = 1024 })
	created := f.call(t, scim.UserCreate, "", "", userBody("Budget", `,"displayName":"`+strings.Repeat("d", 700)+`","emails":[{"value":"one@example.test","type":"work"}]`))
	id, _ := object(t, created.Body)["id"].(string)
	for name, operation := range map[string]string{
		"singular field":   `{"op":"add","path":"externalId","value":"` + strings.Repeat("x", 300) + `"}`,
		"replaced element": `{"op":"replace","path":"emails[type eq \"work\"]","value":{"value":"` + strings.Repeat("e", 300) + `@example.test","type":"work"}}`,
		// Escaped characters fit the raw content budget but not the
		// encoded one: each < encodes as six bytes.
		"escaped singular field":   `{"op":"add","path":"externalId","value":"` + strings.Repeat("<", 60) + `"}`,
		"escaped replaced element": `{"op":"replace","path":"emails[type eq \"work\"]","value":{"value":"one@example.test","type":"work","display":"` + strings.Repeat("<", 60) + `"}}`,
	} {
		f.deny(t, scim.Request{Operation: scim.UserPatch, ResourceID: id, IfMatch: created.ETag, Body: []byte(patchBody(operation))}, 400, "invalidValue")
		if got := f.call(t, scim.UserGet, id, "", ""); got.ETag != created.ETag {
			t.Fatal("a refused over-budget patch changed the resource", name)
		}
	}
}
