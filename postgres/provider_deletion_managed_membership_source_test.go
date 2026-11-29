package scimpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestSSOProviderDeletionManagedMembershipSourceRetirementPolicyRejectsMissingService(t *testing.T) {
	var service *ManagedConnectionService
	err := service.RequireSSOProviderDeletionManagedMembershipSourceRetirementPolicy(context.Background(), kernel.Work{}, nil,
		identity.Command{}, SSOProviderDeletionManagedMembershipRemovalScope{})
	if !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatal("missing native source-retirement service must fail without policy authority", err)
	}
}
