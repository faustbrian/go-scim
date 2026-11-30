package scimpostgres

import (
	"errors"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestManagedDirectoryGroupsSourceRejectsUnconfiguredOwner(t *testing.T) {
	scope := scim.Scope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg",
		ProviderID: "provider-one", ConnectionID: "AAAAAAAAAAAAAAAAAAAAAw"}
	for _, service := range []*ManagedConnectionService{nil, {}} {
		source, err := service.DirectoryGroupsSource(t.Context(), scope)
		if source != nil || !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatal("an unconfigured managed owner supplied directory source custody", err)
		}
	}
}
