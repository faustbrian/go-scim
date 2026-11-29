package scim_test

import (
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestTokenIDRetainsExactCanonicalNonsecretIdentity(t *testing.T) {
	const canonical = "AAAAAAAAAAAAAAAAAAAAAQ"
	id, err := scim.ParseTokenID(canonical)
	if err != nil || string(id) != canonical {
		t.Fatal("valid canonical token identity was not retained", err)
	}
	for _, invalid := range []string{"", "AAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAR", canonical + "=", " " + canonical} {
		if id, err := scim.ParseTokenID(invalid); err == nil || id != "" {
			t.Fatal("invalid token identity accepted")
		}
	}
}
