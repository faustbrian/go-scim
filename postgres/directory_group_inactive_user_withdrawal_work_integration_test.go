//go:build integration

package scimpostgres

import (
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// An IdP usually keeps a deactivated or deleted User in its Groups. The
// selected inactive-User profile lets the exact listed edge withdraw its
// ordinary contribution only while the User stays inactive or tombstoned.
func TestDirectoryGroupInactiveUserWithdrawalNativeWork(t *testing.T) {
	for _, mode := range []string{
		"selected inactive", "selected tombstone",
		"selected active", "selected missing", "selected null", "selected unknown user",
		"selected absent", "selected group tombstone", "selected present",
		"selected wrong edge", "selected wrong kind", "selected malformed", "selected foreign scope",
		"active marker", "role marker", "role inactive marker",
		"late active", "late missing", "late absent",
		"default inactive", "default tombstone",
	} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			user := createNativeNamed(t, f, "InactiveWithdrawalUser", "Withdrawal User")
			members := `,"members":[{"value":"` + user + `","type":"User"}]`
			// With an absent edge the default removal would commit, so the
			// foreign role marker proves its own refusal.
			if mode == "selected absent" || mode == "role inactive marker" {
				members = ""
			}
			group, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", "inactive-withdrawal-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Withdrawal Group"`+members+`}`))
			if err != nil {
				t.Fatal("create native Group", err)
			}
			edge := DirectoryGroupEdge{GroupID: groupID(t, group), UserID: user, Present: mode == "selected present"}
			state := strings.TrimPrefix(strings.TrimPrefix(mode, "selected "), "default ")
			switch {
			case strings.HasPrefix(mode, "late "), mode == "selected absent", mode == "selected group tombstone", mode == "selected present",
				mode == "selected wrong edge", mode == "selected wrong kind", mode == "selected malformed", mode == "selected foreign scope",
				mode == "active marker", mode == "role marker", mode == "role inactive marker":
				state = "inactive"
			}
			if _, err := f.pool.Raw().Exec(f.ctx, directoryGroupActiveWithdrawalUserSQL(state), user); err != nil {
				t.Fatal("set current native User state", err)
			}
			if mode == "selected group tombstone" {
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
			fields := []identity.FeatureField{sourceField, edgeField}
			if !strings.HasPrefix(mode, "default ") {
				// Derive the marker from the edge digest directly so the test also
				// runs against an owner that does not know the selector.
				marker := edgeField
				marker.Name = "scim.directory-group-inactive-user-withdrawal"
				switch mode {
				case "selected wrong edge":
					marker.Value.Bytes = append([]byte(nil), marker.Value.Bytes...)
					marker.Value.Bytes[0] ^= 1
				case "selected wrong kind":
					marker.Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "inactive"}
				case "selected malformed":
					marker.Value.Bytes = marker.Value.Bytes[:31]
				case "active marker":
					active := marker
					active.Name = "scim.directory-group-active-withdrawal"
					fields = append(fields, active)
				case "role inactive marker":
					marker.Name = "scim.directory-group-role-inactive-user-withdrawal"
				case "role marker":
					role := marker
					role.Name = "scim.directory-group-role-active-withdrawal"
					fields = append(fields, role)
				}
				fields = append(fields, marker)
			}
			owner := &directoryGroupActiveWithdrawalWorkOwner{directoryGroupEdgeWorkOwner: directoryGroupEdgeWorkOwner{directorySourceWorkOwner: directorySourceWorkOwner{groups: groups, observation: observation}, edge: edge}}
			switch mode {
			case "late active", "late missing":
				owner.lateUserSQL = directoryGroupActiveWithdrawalUserSQL(strings.TrimPrefix(mode, "late "))
			case "late absent":
				// The source removes the edge after the Apply fence: the selected
				// profile no longer describes the current edge.
				owner.lateUserSQL = `UPDATE scim.groups SET resource=convert_to((convert_from(resource,'UTF8')::jsonb #- '{Attributes,members}')::text,'UTF8') WHERE convert_from(resource,'UTF8')::jsonb #>> '{Attributes,members,0,value}'=$1`
			}
			coordinator, registry := directorySourceWorkCoordinator(t, f, owner)
			command, plan := directoryGroupEdgeWorkCommand(t, f, coordinator, registry, &owner.directoryGroupEdgeWorkOwner, user, fields)
			before := directoryGroupActiveWithdrawalState(t, f)
			out, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
			if mode == "selected inactive" || mode == "selected tombstone" {
				if err != nil || out.Outcome != identity.CommitOutcomeCommitted || owner.applyCalls != 1 || owner.finalCalls != 1 {
					t.Fatal("listed inactive-User withdrawal failed native commit", out.Outcome, err)
				}
				replay, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || out.Feature == nil || *replay.Feature != *out.Feature || owner.applyCalls != 1 || owner.finalCalls != 1 {
					t.Fatal("inactive-User withdrawal replay changed receipt or reexecuted Work", err)
				}
				after := directoryGroupActiveWithdrawalState(t, f)
				if after.effects != before.effects+1 || after.events != before.events+1 || after.users != before.users {
					t.Fatal("committed withdrawal lost atomic effects")
				}
				return
			}
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("unproven inactive-User withdrawal committed", out.Outcome, err)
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
