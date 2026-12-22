//go:build integration

package scimpostgres

import (
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

// A role-bearing Group that still lists a deactivated or deleted User must
// withdraw its role contribution only through the role inactive-User profile.
func TestDirectoryGroupRoleInactiveUserWithdrawalNativeWork(t *testing.T) {
	for _, mode := range []string{
		"selected inactive", "selected tombstone",
		"selected active", "selected missing", "selected null", "selected absent",
		"selected wrong edge", "selected wrong kind", "selected malformed",
		"ordinary marker", "mixed markers", "active marker",
		"late active", "late missing",
		"default inactive", "default tombstone",
	} {
		t.Run(mode, func(t *testing.T) {
			f, owner := directoryGroupRoleWorkFixture(t)
			coordinator, registry := directorySourceWorkCoordinator(t, f, owner)
			var fields []identity.FeatureField
			for _, field := range []func() (identity.FeatureField, error){owner.observation.Field, owner.edge.Field, owner.grant.Field, owner.update.Field} {
				value, err := field()
				if err != nil {
					t.Fatal(err)
				}
				fields = append(fields, value)
			}
			command, plan := directoryGroupRoleWorkCommand(t, f, coordinator, registry, owner, fields)
			if out, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("install actual native role predecessor", err)
			}
			verifyDirectoryGroupRoleInactiveUserWithdrawal(t, f, owner, coordinator, registry, mode)
		})
	}
}

func verifyDirectoryGroupRoleInactiveUserWithdrawal(t *testing.T, f *nativeFixture, owner *directoryGroupRoleWorkOwner, coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry, mode string) {
	t.Helper()
	// With an absent edge the default removal would commit, so the foreign
	// ordinary marker proves its own refusal.
	if mode == "selected absent" || mode == "ordinary marker" {
		group, err := owner.groups.Execute(f.ctx, groupRequest(f, scim.GroupGet, owner.edge.GroupID, "", "", ""))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := owner.groups.Execute(f.ctx, groupRequest(f, scim.GroupPatch, owner.edge.GroupID, group.ETag, "withdraw-role-edge", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members"}]}`)); err != nil {
			t.Fatal("withdraw exact native Group edge", err)
		}
	}
	owner.edge.Present = false
	state := strings.TrimPrefix(strings.TrimPrefix(mode, "selected "), "default ")
	switch mode {
	case "selected absent", "selected wrong edge", "selected wrong kind", "selected malformed", "ordinary marker", "mixed markers", "active marker", "late active", "late missing":
		state = "inactive"
	}
	if _, err := f.pool.Raw().Exec(f.ctx, directoryGroupActiveWithdrawalUserSQL(state), owner.edge.UserID); err != nil {
		t.Fatal("select current native User projection state", err)
	}
	if strings.HasPrefix(mode, "late ") {
		owner.late = "user-" + strings.TrimPrefix(mode, "late ")
	}
	var err error
	owner.observation, err = owner.groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	repository := owner.groups.native.organizations
	initial, err := repository.ObserveDirectoryTeamMembership(f.ctx, owner.source.Scope)
	if err != nil || !initial.Source || initial.Version != 1 {
		t.Fatal("missing role grant predecessor", err)
	}
	owner.input.Active, owner.input.ExpectedVersion = false, initial.Version
	owner.input.OrganizationVersion = initial.OrganizationVersion
	owner.input.MemberAuthorizationVersion = initial.MemberAuthorizationVersion
	owner.grant, err = organizationpg.NewDirectoryTeamGrantUpdate(owner.input)
	if err != nil {
		t.Fatal(err)
	}
	owner.update, err = organizationpg.NewDirectoryTeamRoleUpdate(owner.grant, owner.source, 0)
	if err != nil {
		t.Fatal(err)
	}
	fields := make([]identity.FeatureField, 0, 6)
	for _, field := range []func() (identity.FeatureField, error){owner.observation.Field, owner.edge.Field, owner.grant.Field, owner.update.Field} {
		value, err := field()
		if err != nil {
			t.Fatal(err)
		}
		fields = append(fields, value)
	}
	if !strings.HasPrefix(mode, "default ") {
		// Derive the marker from the edge digest so the test also runs against
		// an owner that does not know the selector.
		marker, err := owner.edge.Field()
		if err != nil {
			t.Fatal(err)
		}
		marker.Name = "scim.directory-group-role-inactive-user-withdrawal"
		switch mode {
		case "selected wrong edge":
			marker.Value.Bytes = append([]byte(nil), marker.Value.Bytes...)
			marker.Value.Bytes[0] ^= 1
		case "selected wrong kind":
			marker.Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "inactive"}
		case "selected malformed":
			marker.Value.Bytes = marker.Value.Bytes[:31]
		case "ordinary marker":
			marker.Name = "scim.directory-group-inactive-user-withdrawal"
		case "mixed markers":
			ordinary := marker
			ordinary.Name = "scim.directory-group-inactive-user-withdrawal"
			fields = append(fields, ordinary)
		case "active marker":
			active := marker
			active.Name = "scim.directory-group-role-active-withdrawal"
			fields = append(fields, active)
		}
		fields = append(fields, marker)
	}
	command, plan := directoryGroupRoleWorkCommand(t, f, coordinator, registry, owner, fields)
	before := directoryGroupRoleWithdrawalState(t, f)
	beforeFinalCalls := owner.finalCalls
	out, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
	if mode != "selected inactive" && mode != "selected tombstone" {
		if err == nil || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("unproven inactive-User role withdrawal committed", out.Outcome, err)
		}
		if directoryGroupRoleWithdrawalState(t, f) != before {
			t.Fatal("denied withdrawal changed role, membership, authorization, event or native projection state")
		}
		if strings.HasPrefix(mode, "late ") && owner.finalCalls != beforeFinalCalls+1 {
			t.Fatal("late User activity denial did not reach the final Work fence")
		}
		return
	}
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Feature == nil || out.Feature.BeforeVersion != 1 || out.Feature.AfterVersion != 2 {
		t.Fatal("listed inactive-User edge did not withdraw its own role", err)
	}
	replayed, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
	if err != nil || replayed.Feature == nil || *replayed.Feature != *out.Feature || owner.applyCalls != 2 {
		t.Fatal("original withdrawal receipt was not recovered exactly", err)
	}
	after, err := repository.ObserveDirectoryTeamMembership(f.ctx, owner.source.Scope)
	var roles int
	readErr := f.pool.Raw().QueryRow(f.ctx, "SELECT count(*) FROM organization.directory_team_role_grants").Scan(&roles)
	if err != nil || readErr != nil || after.Source || after.Version != 2 || roles != 0 {
		t.Fatal("withdrawal did not remove exactly its own role contribution", err, readErr)
	}
}
