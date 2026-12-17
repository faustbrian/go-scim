package scimpostgres

import (
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
)

// Detached shape tests do not authenticate an observation. Production obtains
// carry from the actual committed child and Organization command_effects first.
func TestManagedReconcileApplySuccessorPreservesOriginalHumanAndDeadline(t *testing.T) {
	now := time.Now().UTC()
	original := organization.CredentialAuthorityObservation{
		TenantID: "tenant", OrganizationID: "organization", Version: 7, CredentialVersion: 3,
		Actor:         organization.Member{TenantID: "tenant", OrganizationID: "organization", UserID: "administrator", Role: organization.RoleAdministrator, Active: true, Version: 2, AuthorizationVersion: 5},
		ReadStartedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Second),
	}
	carried := original
	carried.Version++
	current := carried
	if err := validateManagedReconcileApplySuccessor(original, current, carried); err != nil {
		t.Fatal("exact native last-source successor rejected", err)
	}
	for _, test := range []struct {
		name   string
		change func(*organization.CredentialAuthorityObservation, *organization.CredentialAuthorityObservation)
	}{
		{"unrelated later owner", func(current, carried *organization.CredentialAuthorityObservation) { current.Version++ }},
		{"arbitrary newer carry", func(current, carried *organization.CredentialAuthorityObservation) {
			current.Version++
			carried.Version++
		}},
		{"other tenant", func(current, carried *organization.CredentialAuthorityObservation) { carried.TenantID = "other-tenant" }},
		{"other owner", func(current, carried *organization.CredentialAuthorityObservation) {
			carried.OrganizationID = "other-organization"
		}},
		{"changed human", func(current, carried *organization.CredentialAuthorityObservation) {
			current.Actor.UserID = "other-administrator"
		}},
		{"changed human incarnation", func(current, carried *organization.CredentialAuthorityObservation) { current.Actor.Version++ }},
		{"changed credential epoch", func(current, carried *organization.CredentialAuthorityObservation) { current.CredentialVersion++ }},
		{"renewed deadline", func(current, carried *organization.CredentialAuthorityObservation) {
			carried.ValidUntil = carried.ValidUntil.Add(time.Second)
		}},
		{"renewed observation", func(current, carried *organization.CredentialAuthorityObservation) {
			carried.VerifiedAt = carried.VerifiedAt.Add(time.Millisecond)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changedCurrent, changedCarry := current, carried
			test.change(&changedCurrent, &changedCarry)
			if validateManagedReconcileApplySuccessor(original, changedCurrent, changedCarry) == nil {
				t.Fatal("unrelated authority accepted as exact original child successor")
			}
		})
	}
}
