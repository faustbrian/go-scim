package scim_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

func TestConnectionServiceCredentialResultsRefuseImplicitExport(t *testing.T) {
	for _, value := range []any{
		scim.ConnectionCreateResult{Bearer: authentication.NewBearerCredential("synthetic-create-private")},
		scim.ConnectionRotateResult{Bearer: authentication.NewBearerCredential("synthetic-rotate-private")},
	} {
		if encoded, err := json.Marshal(value); err == nil || len(encoded) != 0 {
			t.Fatal("credential-bearing result permitted implicit export")
		}
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if rendered := fmt.Sprintf(format, value); strings.Contains(rendered, "private") || !strings.Contains(rendered, "redacted") {
				t.Fatal("credential result formatting did not redact custody")
			}
		}
	}
}
