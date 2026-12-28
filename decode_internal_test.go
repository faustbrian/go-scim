package scim

import (
	"errors"
	"testing"
)

// TestDecodeObjectRefusesMismatchedAndUnterminatedContainers pins the
// decoder's own end-of-container refusals: an object or array closed by the
// wrong delimiter, or not closed at all, is a 400 invalidSyntax.
func TestDecodeObjectRefusesMismatchedAndUnterminatedContainers(t *testing.T) {
	for _, body := range []string{`{"userName":"a"`, `{"a":1]`, `{"emails":[1`, `{"a":[1}`} {
		doc, err := decodeObject([]byte(body), DefaultLimits())
		var typed *Error
		if doc != nil || !errors.As(err, &typed) || typed.StatusCode() != 400 || typed.SCIMType() != "invalidSyntax" {
			t.Fatal("a broken container decoded or was misclassified", body, err)
		}
	}
}
