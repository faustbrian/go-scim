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

// directoryGroupRelistUserSQL makes the exact Group list the User ($1) again,
// as the source does when it re-adds a removed member.
func directoryGroupRelistUserSQL(baseURL, groupID string) string {
	return `UPDATE scim.groups SET resource=convert_to(jsonb_set(convert_from(resource,'UTF8')::jsonb,'{Attributes,members}',jsonb_build_array(jsonb_build_object('value',$1::text,'type','User','$ref','` + baseURL + `/Users/'||$1::text)))::text,'UTF8') WHERE resource_id='` + groupID + `'`
}

// Many sources remove a deactivated or deleted User from its Groups as well.
// The selected absent-edge inactive-User profile withdraws that ordinary
// contribution only while the edge stays absent and the User stays inactive
// or tombstoned.
func TestDirectoryGroupAbsentInactiveUserWithdrawalNativeWork(t *testing.T) {
	for _, mode := range []string{
		"selected inactive", "selected tombstone", "selected group tombstone",
		"selected active", "selected missing", "selected null", "selected unknown user",
		"selected listed", "selected present", "selected group tombstone active",
		"selected wrong edge", "selected wrong kind", "selected malformed", "selected foreign scope",
		"active marker", "role marker", "role absent marker", "listed marker",
		"late active", "late missing", "late listed",
	} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			user := createNativeNamed(t, f, "AbsentInactiveUser", "Withdrawal User")
			members := ""
			if mode == "selected listed" || mode == "selected present" {
				members = `,"members":[{"value":"` + user + `","type":"User"}]`
			}
			group, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", "absent-inactive-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Withdrawal Group"`+members+`}`))
			if err != nil {
				t.Fatal("create native Group", err)
			}
			edge := DirectoryGroupEdge{GroupID: groupID(t, group), UserID: user, Present: mode == "selected present"}
			state := "inactive"
			switch mode {
			case "selected tombstone", "selected active", "selected missing", "selected null", "selected unknown user":
				state = strings.TrimPrefix(mode, "selected ")
			case "selected group tombstone active":
				state = "active"
			}
			if _, err := f.pool.Raw().Exec(f.ctx, directoryGroupActiveWithdrawalUserSQL(state), user); err != nil {
				t.Fatal("set current native User state", err)
			}
			if strings.HasPrefix(mode, "selected group tombstone") {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.groups SET resource=convert_to('null','UTF8'),deleted_at=clock_timestamp(),generation=generation+1 WHERE resource_id=$1`, edge.GroupID); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "selected foreign scope" {
				foreign := f.config
				foreign.Scope.ConnectionID = "connection-b"
				service, err := NewService(f.pool, foreign, f.keys)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := service.InitializeConfiguredConnection(f.ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET connection_id='connection-b' WHERE resource_id=$1`, user); err != nil {
					t.Fatal(err)
				}
			}
			observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			sourceField, err := observation.Field()
			if err != nil {
				t.Fatal(err)
			}
			edgeField, err := edge.Field()
			if err != nil {
				t.Fatal(err)
			}
			// Derive the marker from the edge digest directly so the test also
			// runs against an owner that does not know the selector.
			marker := edgeField
			marker.Name = "scim.directory-group-absent-inactive-user-withdrawal"
			fields := []identity.FeatureField{sourceField, edgeField}
			switch mode {
			case "selected wrong edge":
				marker.Value.Bytes = append([]byte(nil), marker.Value.Bytes...)
				marker.Value.Bytes[0] ^= 1
			case "selected wrong kind":
				marker.Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "inactive"}
			case "selected malformed":
				marker.Value.Bytes = marker.Value.Bytes[:31]
			case "active marker", "role marker", "listed marker":
				other := marker
				other.Name = map[string]string{
					"active marker": "scim.directory-group-active-withdrawal",
					"role marker":   "scim.directory-group-role-active-withdrawal",
					"listed marker": "scim.directory-group-inactive-user-withdrawal",
				}[mode]
				fields = append(fields, other)
			case "role absent marker":
				// The default removal would commit this absent edge, so only the
				// refusal of the foreign role selector denies it.
				marker.Name = "scim.directory-group-role-absent-inactive-user-withdrawal"
			}
			fields = append(fields, marker)
			owner := &directoryGroupActiveWithdrawalWorkOwner{directoryGroupEdgeWorkOwner: directoryGroupEdgeWorkOwner{directorySourceWorkOwner: directorySourceWorkOwner{groups: groups, observation: observation}, edge: edge}}
			switch mode {
			case "late active", "late missing":
				owner.lateUserSQL = directoryGroupActiveWithdrawalUserSQL(strings.TrimPrefix(mode, "late "))
			case "late listed":
				// The source re-adds the edge after the Apply fence: the selected
				// profile no longer describes the current edge.
				owner.lateUserSQL = directoryGroupRelistUserSQL(f.config.BaseURL, edge.GroupID)
			}
			coordinator, registry := directorySourceWorkCoordinator(t, f, owner)
			command, plan := directoryGroupEdgeWorkCommand(t, f, coordinator, registry, &owner.directoryGroupEdgeWorkOwner, user, fields)
			before := directoryGroupActiveWithdrawalState(t, f)
			out, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
			switch mode {
			case "selected inactive", "selected tombstone", "selected group tombstone":
				if err != nil || out.Outcome != identity.CommitOutcomeCommitted || owner.applyCalls != 1 || owner.finalCalls != 1 {
					t.Fatal("absent-edge inactive-User withdrawal failed native commit", out.Outcome, err)
				}
				replay, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || out.Feature == nil || *replay.Feature != *out.Feature || owner.applyCalls != 1 || owner.finalCalls != 1 {
					t.Fatal("absent-edge withdrawal replay changed receipt or reexecuted Work", err)
				}
				after := directoryGroupActiveWithdrawalState(t, f)
				if after.effects != before.effects+1 || after.events != before.events+1 || after.users != before.users {
					t.Fatal("committed withdrawal lost atomic effects")
				}
				return
			}
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("unproven absent-edge inactive-User withdrawal committed", out.Outcome, err)
			}
			if after := directoryGroupActiveWithdrawalState(t, f); after != before {
				t.Fatal("denied withdrawal leaked provisional User, lifecycle or effect state")
			}
			wantFinal := 0
			if owner.lateUserSQL != "" {
				wantFinal = 1
			}
			if owner.applyCalls != 1 || owner.finalCalls != wantFinal {
				t.Fatal("denial did not reach the intended native Work phase", owner.applyCalls, owner.finalCalls)
			}
		})
	}
}

// A role-bearing Group that no longer lists a deactivated or deleted User
// withdraws its role contribution only through the role absent-edge profile.
func TestDirectoryGroupRoleAbsentInactiveUserWithdrawalNativeWork(t *testing.T) {
	for _, mode := range []string{
		"selected inactive", "selected tombstone", "selected group tombstone",
		"selected active", "selected missing", "selected null", "selected listed",
		"selected wrong edge", "selected wrong kind", "selected malformed",
		"ordinary marker", "mixed markers", "active marker", "listed marker",
		"late active", "late missing", "late listed",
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
			verifyDirectoryGroupRoleAbsentInactiveUserWithdrawal(t, f, owner, coordinator, registry, mode)
		})
	}
}

func verifyDirectoryGroupRoleAbsentInactiveUserWithdrawal(t *testing.T, f *nativeFixture, owner *directoryGroupRoleWorkOwner, coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry, mode string) {
	t.Helper()
	switch mode {
	case "selected listed":
	case "selected group tombstone":
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.groups SET resource=convert_to('null','UTF8'),deleted_at=clock_timestamp(),generation=generation+1 WHERE resource_id=$1`, owner.edge.GroupID); err != nil {
			t.Fatal(err)
		}
	default:
		group, err := owner.groups.Execute(f.ctx, groupRequest(f, scim.GroupGet, owner.edge.GroupID, "", "", ""))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := owner.groups.Execute(f.ctx, groupRequest(f, scim.GroupPatch, owner.edge.GroupID, group.ETag, "withdraw-role-edge", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members"}]}`)); err != nil {
			t.Fatal("withdraw exact native Group edge", err)
		}
	}
	owner.edge.Present = false
	state := "inactive"
	switch mode {
	case "selected tombstone", "selected active", "selected missing", "selected null":
		state = strings.TrimPrefix(mode, "selected ")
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
	// Derive the marker from the edge digest so the test also runs against an
	// owner that does not know the selector.
	marker, err := owner.edge.Field()
	if err != nil {
		t.Fatal(err)
	}
	marker.Name = "scim.directory-group-role-absent-inactive-user-withdrawal"
	switch mode {
	case "selected wrong edge":
		marker.Value.Bytes = append([]byte(nil), marker.Value.Bytes...)
		marker.Value.Bytes[0] ^= 1
	case "selected wrong kind":
		marker.Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "inactive"}
	case "selected malformed":
		marker.Value.Bytes = marker.Value.Bytes[:31]
	case "ordinary marker":
		// The default role removal would commit this absent edge, so only the
		// refusal of the foreign ordinary selector denies it.
		marker.Name = "scim.directory-group-absent-inactive-user-withdrawal"
	case "mixed markers", "active marker", "listed marker":
		other := marker
		other.Name = map[string]string{
			"mixed markers": "scim.directory-group-absent-inactive-user-withdrawal",
			"active marker": "scim.directory-group-role-active-withdrawal",
			"listed marker": "scim.directory-group-role-inactive-user-withdrawal",
		}[mode]
		fields = append(fields, other)
	}
	fields = append(fields, marker)
	command, plan := directoryGroupRoleWorkCommand(t, f, coordinator, registry, owner, fields)
	before := directoryGroupRoleWithdrawalState(t, f)
	beforeApplyCalls, beforeFinalCalls := owner.applyCalls, owner.finalCalls
	out, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
	switch mode {
	case "selected inactive", "selected tombstone", "selected group tombstone":
	default:
		if err == nil || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("unproven absent-edge inactive-User role withdrawal committed", out.Outcome, err)
		}
		if directoryGroupRoleWithdrawalState(t, f) != before {
			t.Fatal("denied withdrawal changed role, membership, authorization, event or native projection state")
		}
		if strings.HasPrefix(mode, "late ") && owner.finalCalls != beforeFinalCalls+1 {
			t.Fatal("late source change did not reach the actual final Work fence")
		}
		return
	}
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Feature == nil || out.Feature.BeforeVersion != 1 || out.Feature.AfterVersion != 2 {
		t.Fatal("absent edge to an inactive User did not withdraw its own role", err)
	}
	replayed, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
	if err != nil || replayed.Feature == nil || *replayed.Feature != *out.Feature || owner.applyCalls != beforeApplyCalls+1 {
		t.Fatal("original withdrawal receipt was not recovered exactly", err)
	}
	after, err := repository.ObserveDirectoryTeamMembership(f.ctx, owner.source.Scope)
	var roles int
	readErr := f.pool.Raw().QueryRow(f.ctx, "SELECT count(*) FROM organization.directory_team_role_grants").Scan(&roles)
	if err != nil || readErr != nil || after.Source || after.Version != 2 || roles != 0 {
		t.Fatal("withdrawal did not remove exactly its own role contribution", err, readErr)
	}
}
