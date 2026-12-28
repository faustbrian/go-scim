package scim_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/faustbrian/go-scim"
)

// TestRequestBodyDecoderRefusesEachMalformedShape sends each malformed or
// unbounded JSON body through a real Users create and asserts the typed
// protocol refusal: syntax errors are invalidSyntax, bound breaches are
// invalidValue, and nothing reaches the store.
func TestRequestBodyDecoderRefusesEachMalformedShape(t *testing.T) {
	limits := scim.DefaultLimits()
	keys := make([]string, limits.ResourceAttributes+1)
	for i := range keys {
		keys[i] = `"k` + strconv.Itoa(i) + `":1`
	}
	items := strings.TrimSuffix(strings.Repeat("1,", limits.ResourceAttributes+1), ",")
	for name, tc := range map[string]struct {
		body     string
		scimType string
	}{
		"invalid UTF-8":        {"{\"userName\":\"\xff\"}", "invalidSyntax"},
		"malformed member":     {`{,}`, "invalidSyntax"},
		"key over StringBytes": {`{"` + strings.Repeat("k", limits.StringBytes+1) + `":1}`, "invalidValue"},
		"too many attributes":  {`{` + strings.Join(keys, ",") + `}`, "invalidValue"},
		"unterminated object":  {`{"userName":"a"`, "invalidSyntax"},
		"too many array items": {`{"emails":[` + items + `]}`, "invalidValue"},
		"unterminated array":   {`{"emails":[1`, "invalidSyntax"},
		"trailing document":    {`{}{}`, "invalidSyntax"},
	} {
		f := newProtocolFixture(t)
		f.deny(t, scim.Request{Operation: scim.UserCreate, Body: []byte(tc.body)}, 400, tc.scimType)
		if len(f.store.resources) != 0 {
			t.Fatal("a malformed body reached the store", name)
		}
	}
}
