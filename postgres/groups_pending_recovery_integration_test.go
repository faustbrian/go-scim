//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

// pendingRecoveryStore runs the original PATCH's frozen preparation, then
// asks the kernel to recover the expired pending command through the native
// participant instead of re-executing it.
type pendingRecoveryStore struct {
	*protocolBridge
	result identity.CommandResult
	err    error
	ran    bool
}

func (s *pendingRecoveryStore) CommitGroup(ctx context.Context, prepared scim.PreparedWrite, change scim.Change) (scim.WriteResult, error) {
	i, err := currentInvocation(ctx)
	if err != nil || i.phase == nil || change.Resource == nil {
		return scim.WriteResult{}, identity.ForbiddenError{}
	}
	p := i.phase
	wire, err := json.Marshal(change.Resource)
	if err != nil || json.Unmarshal(wire, &p.resource) != nil {
		return scim.WriteResult{}, identity.UnavailableError{}
	}
	if err := p.initialize(ctx, prepared.Intent.CanonicalRequest); err != nil {
		return scim.WriteResult{}, err
	}
	spec, _ := p.command.Feature()
	b := spec.Binding
	query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
	s.ran = true
	s.result, s.err = p.coordinator.RecoverFeatureCommand(ctx, query, p.service.caller(b.OperationID, string(b.UserID), "identity.user"))
	return scim.WriteResult{Outcome: scim.WriteOutcomeUnknown}, identity.UnavailableError{}
}

// RecoverFeatureCommand reaches RecoverParticipant for an expired pending
// Group mutation. An advanced projection is not rollback proof; the exact
// original projection is.
func TestNativeGroupsPendingRecoveryRequiresExactOriginalProjection(t *testing.T) {
	for _, mode := range []string{"unchanged", "overwritten"} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			seed, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", "seed", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Before"}`))
			if err != nil {
				t.Fatal(err)
			}
			id := groupID(t, seed)
			request := groupRequest(f, scim.GroupPatch, id, seed.ETag, "pending-recovery", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"After"}]}`)
			fault := &nativeCommitFault{reservation: true}
			pool, err := database.Connect(f.ctx, database.Config{DSN: os.Getenv(integrationDSNVariable), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
				c.ConnConfig.Database = f.pool.Raw().Config().ConnConfig.Database
				c.ConnConfig.DialFunc = fault.dial
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := pool.Shutdown(ctx); err != nil {
					t.Error("pending Group pool cleanup", err)
				}
			}()
			f.config.Coordinator.LeaseDuration = 100 * time.Millisecond
			if response, err := groupsOnPool(t, f, pool).Execute(f.ctx, request); protocolStatus(err) != 503 || len(response.Body) != 0 || !fault.hit.Load() {
				t.Fatal("actual pending Group reservation COMMIT acknowledgement was not lost", err)
			}
			var original string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT encode(command_id,'hex') FROM identity.commands WHERE purpose=$1 AND state='pending'`, string(scim.GroupPatch)).Scan(&original); err != nil {
				t.Fatal("original pending command absent", err)
			}
			var winner scim.Response
			if mode == "overwritten" {
				winner, err = groups.Execute(f.ctx, groupRequest(f, scim.GroupReplace, id, seed.ETag, "winner", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Winner"}`))
				if err != nil {
					t.Fatal("genuine advancing competitor", err)
				}
			}
			timer := time.NewTimer(150 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-f.ctx.Done():
				t.Fatal("pending Group lease wait cancelled")
			}
			native, err := NewService(f.pool, f.config, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			store := &pendingRecoveryStore{protocolBridge: &protocolBridge{service: native, groups: true}}
			c := native.config()
			protocol, err := scim.NewGroupsService(scim.GroupsConfig{Store: store, Authenticator: store, Authorizer: store, Mapper: store, Limits: c.Limits, GroupMembers: scim.DefaultGroupMembers, BaseURL: c.BaseURL, RequestTimeout: c.MaximumDuration})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = (&GroupsService{native: native, protocol: protocol, maximumMembers: scim.DefaultGroupMembers}).Execute(f.ctx, request)
			if !store.ran {
				t.Fatal("the original PATCH did not reach recovery through its frozen preparation")
			}
			var state string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state FROM identity.commands WHERE encode(command_id,'hex')=$1`, original).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if mode == "overwritten" {
				// Another command replaced the projection, so the original's
				// absence from it proves nothing: the command stays pending.
				if _, unavailable := errors.AsType[identity.UnavailableError](store.err); !unavailable || store.result.Outcome != identity.CommitOutcomeInProgress || state != "pending" {
					t.Fatal("an advanced projection became rollback proof", store.result.Outcome, store.err, state)
				}
				if current, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupGet, id, "", "", "")); err != nil || current.ETag != winner.ETag {
					t.Fatal("recovery changed the winning Group", err)
				}
				return
			}
			// The exact original live row and generation remain, so the
			// original PATCH cannot have committed.
			if store.result.Outcome != identity.CommitOutcomeNotCommitted || state != "aborted" {
				t.Fatal("the unchanged original projection did not prove non-commit", store.result.Outcome, store.err, state)
			}
			if current, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupGet, id, "", "", "")); err != nil || current.ETag != seed.ETag {
				t.Fatal("recovery changed the original Group", err)
			}
		})
	}
}
