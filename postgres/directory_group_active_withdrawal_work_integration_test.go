//go:build integration

package scimpostgres

import (
	"context"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

type directoryGroupActiveWithdrawalWorkOwner struct {
	directoryGroupEdgeWorkOwner
	lateUserSQL string
}

func (p *directoryGroupActiveWithdrawalWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	if err := p.groups.RequireDirectoryGroupEdge(ctx, w, p, command, p.observation, p.edge); err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.lateUserSQL != "" {
		if _, err := w.Exec(ctx, p.lateUserSQL, p.edge.UserID); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 0, AfterVersion: 1}, nil
}

func (p *directoryGroupActiveWithdrawalWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	if command != p.command {
		return identity.ForbiddenError{}
	}
	return p.groups.RequireDirectoryGroupEdgeAtCommit(ctx, w, p, command, p.observation, p.edge)
}

func TestDirectoryGroupActiveWithdrawalNativeWork(t *testing.T) {
	for _, mode := range []string{
		"selected active", "selected inactive", "selected missing", "selected null", "selected tombstone", "selected unknown user",
		"late inactive", "late missing", "late null", "late tombstone",
		"selected wrong edge", "selected wrong kind", "selected malformed", "selected present", "selected foreign scope",
		"role marker", "mixed markers", "default inactive", "default missing", "default null", "default tombstone",
	} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			user := createNativeNamed(t, f, "ActiveWithdrawalUser", "Withdrawal User")
			members := ""
			if mode == "selected present" {
				members = `,"members":[{"value":"` + user + `","type":"User"}]`
			}
			group, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", "active-withdrawal-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Withdrawal Group"`+members+`}`))
			if err != nil {
				t.Fatal("create native Group", err)
			}
			edge := DirectoryGroupEdge{GroupID: groupID(t, group), UserID: user, Present: mode == "selected present"}
			state := strings.TrimPrefix(strings.TrimPrefix(mode, "selected "), "default ")
			if strings.HasPrefix(mode, "late ") {
				state = "active"
			}
			if _, err := f.pool.Raw().Exec(f.ctx, directoryGroupActiveWithdrawalUserSQL(state), user); err != nil {
				t.Fatal("set current native User state", err)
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
				// Use the original edge digest directly so the regression can run
				// against the pre-selector owner and expose ignored selection.
				marker := edgeField
				marker.Name = "scim.directory-group-active-withdrawal"
				switch mode {
				case "selected wrong edge":
					marker.Value.Bytes = append([]byte(nil), marker.Value.Bytes...)
					marker.Value.Bytes[0] ^= 1
				case "selected wrong kind":
					marker.Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "active"}
				case "selected malformed":
					marker.Value.Bytes = marker.Value.Bytes[:31]
				case "role marker":
					marker.Name = "scim.directory-group-role-active-withdrawal"
				case "mixed markers":
					roleMarker := marker
					roleMarker.Name = "scim.directory-group-role-active-withdrawal"
					fields = append(fields, roleMarker)
				}
				fields = append(fields, marker)
			}
			owner := &directoryGroupActiveWithdrawalWorkOwner{directoryGroupEdgeWorkOwner: directoryGroupEdgeWorkOwner{directorySourceWorkOwner: directorySourceWorkOwner{groups: groups, observation: observation}, edge: edge}}
			if strings.HasPrefix(mode, "late ") {
				owner.lateUserSQL = directoryGroupActiveWithdrawalUserSQL(strings.TrimPrefix(mode, "late "))
			}
			coordinator, registry := directorySourceWorkCoordinator(t, f, owner)
			command, plan := directoryGroupEdgeWorkCommand(t, f, coordinator, registry, &owner.directoryGroupEdgeWorkOwner, user, fields)
			before := directoryGroupActiveWithdrawalState(t, f)
			out, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
			wantCommit := mode == "selected active" || strings.HasPrefix(mode, "default ")
			if wantCommit {
				if err != nil || out.Outcome != identity.CommitOutcomeCommitted || owner.applyCalls != 1 || owner.finalCalls != 1 {
					t.Fatal("supported ordinary withdrawal failed native commit", out.Outcome, err)
				}
				replay, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || out.Feature == nil || *replay.Feature != *out.Feature || owner.applyCalls != 1 || owner.finalCalls != 1 {
					t.Fatal("ordinary withdrawal replay changed receipt or reexecuted Work", err)
				}
				after := directoryGroupActiveWithdrawalState(t, f)
				if after.effects != before.effects+1 || after.events != before.events+1 || after.users != before.users {
					t.Fatal("committed withdrawal lost atomic effects")
				}
				return
			}
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("unproven active-only ordinary withdrawal committed", out.Outcome, err)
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

func directoryGroupActiveWithdrawalUserSQL(state string) string {
	switch state {
	case "inactive":
		return `UPDATE scim.users SET resource=convert_to(jsonb_set(convert_from(resource,'UTF8')::jsonb,'{Attributes,active}','false')::text,'UTF8') WHERE resource_id=$1`
	case "missing":
		return `UPDATE scim.users SET resource=convert_to((convert_from(resource,'UTF8')::jsonb #- '{Attributes,active}')::text,'UTF8') WHERE resource_id=$1`
	case "null":
		return `UPDATE scim.users SET resource=convert_to(jsonb_set(convert_from(resource,'UTF8')::jsonb,'{Attributes,active}','null')::text,'UTF8') WHERE resource_id=$1`
	case "tombstone":
		return `UPDATE scim.users SET resource=convert_to('null','UTF8'),deleted_at=clock_timestamp(),generation=generation+1 WHERE resource_id=$1`
	case "unknown user":
		return `DELETE FROM scim.users WHERE resource_id=$1`
	default:
		return `UPDATE scim.users SET resource=convert_to(jsonb_set(convert_from(resource,'UTF8')::jsonb,'{Attributes,active}','true')::text,'UTF8') WHERE resource_id=$1`
	}
}

func TestDirectoryGroupActiveWithdrawalRejectsRoleProfileNativeWork(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary marker", true: "mixed markers"}[mixed], func(t *testing.T) {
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
			absent := owner.edge
			absent.Present = false
			marker, err := absent.Field()
			if err != nil {
				t.Fatal(err)
			}
			marker.Name = "scim.directory-group-active-withdrawal"
			fields = append(fields, marker)
			if mixed {
				marker.Name = "scim.directory-group-role-active-withdrawal"
				fields = append(fields, marker)
			}
			command, plan := directoryGroupRoleWorkCommand(t, f, coordinator, registry, owner, fields)
			before := directoryGroupRoleWithdrawalState(t, f)
			out, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted || owner.applyCalls != 1 || owner.finalCalls != 0 {
				t.Fatal("ordinary selector acquired a role profile", out.Outcome, err)
			}
			if after := directoryGroupRoleWithdrawalState(t, f); after != before {
				t.Fatal("wrong-profile denial leaked native role or membership state")
			}
		})
	}
}

type directoryGroupActiveWithdrawalSnapshot struct {
	users   string
	effects int
	events  int
}

func directoryGroupActiveWithdrawalState(t *testing.T, f *nativeFixture) directoryGroupActiveWithdrawalSnapshot {
	t.Helper()
	var state directoryGroupActiveWithdrawalSnapshot
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT coalesce(jsonb_agg(to_jsonb(u) ORDER BY resource_id)::text,'[]') FROM scim.users u),(SELECT count(*) FROM public.directory_source_test_effects),(SELECT count(*) FROM public.outbox_messages)`).Scan(&state.users, &state.effects, &state.events); err != nil {
		t.Fatal(err)
	}
	return state
}
