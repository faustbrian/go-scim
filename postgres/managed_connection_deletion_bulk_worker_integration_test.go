//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
)

func deletionBulkWorkerKey(t *testing.T, raw string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(raw))
	if err != nil {
		t.Fatal("validate original Bulk worker attempt key", err)
	}
	return key
}

func TestManagedConnectionDeletionBulkWorkerCheckpointsBlockerAndReplaysOriginalAttempt(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	first, blocked, last := managedDeletionBulkCommand(2), managedDeletionBulkCommand(3), managedDeletionBulkCommand(4)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, first, []string{"succeeded"})
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, blocked, []string{"running"})
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, last, []string{"failed"})
	sibling := admitManagedDeletionBulkScope(t, f, service, "bulk-worker-sibling")
	seedManagedDeletionBulkParent(t, f, sibling.Connection, managedDeletionBulkCommand(1), []string{"running"})
	before := deletionBulkProgressRetainedState(t, f)
	originalScope := scope
	originalKey := deletionBulkWorkerKey(t, "bulk-worker-original-attempt")
	original, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, originalScope, originalKey)
	wantOriginal := ConnectionDeletionBulkProgress{Revision: 1, After: first, BlockedOn: blocked, CommandID: original.CommandID}
	if err != nil || original.CommandID == "" || original != wantOriginal {
		t.Fatal("public worker did not retain the terminal prefix and first incomplete parent", original, err)
	}
	if current, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || current != original || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("public worker changed retained Bulk evidence or nonterminal deletion state", current, err)
	}
	history := deletionBulkProgressHistory(t, f)
	if replay, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, originalScope, originalKey); err != nil || replay != original || deletionBulkProgressHistory(t, f) != history {
		t.Fatal("same original key did not return the exact committed first checkpoint", replay, err)
	}
	scope.ExpectedRevision = 1
	stalledKey := deletionBulkWorkerKey(t, "bulk-worker-known-no-progress-attempt")
	if result, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, stalledKey); !errors.As(err, new(identity.ConflictError)) || result != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("unchanged blocker created a successor or exposed provisional progress", result, err)
	}
	if result, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, originalKey); err == nil || result != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history {
		t.Fatal("original key accepted a changed expected revision", result, err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.bulk_children SET status='succeeded',result_code=204,result_resource_id=command_id WHERE parent_id=$1`, string(blocked)); err != nil {
		t.Fatal("finish the retained blocking child", err)
	}
	before = deletionBulkProgressRetainedState(t, f)
	next, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "bulk-worker-next-attempt"))
	wantNext := ConnectionDeletionBulkProgress{Revision: 2, After: last, Exhausted: true, CommandID: next.CommandID}
	if err != nil || next.CommandID == "" || next.CommandID == original.CommandID || next != wantNext {
		t.Fatal("fresh attempt did not release the blocker and checkpoint the remaining terminal prefix", next, err)
	}
	history = deletionBulkProgressHistory(t, f)
	for range 2 {
		if replay, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, originalScope, originalKey); err != nil || replay != original {
			t.Fatal("old attempt replay adopted the later revision rather than its original blocker", replay, err)
		}
	}
	if current, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || current != next || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("old replay rewound current progress, changed retained evidence, or settled deletion", current, err)
	}
}

func TestManagedConnectionDeletionBulkWorkerRejectsUnauthenticatedWrongTenantAndChangedAdmission(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, managedDeletionBulkCommand(1), []string{"running"})
	provisioning, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "bulk-worker-provisioning-only", "bulk-worker-provisioning-only-create"))
	if err != nil {
		t.Fatal("create issued provisioning-only bearer", err)
	}
	before := deletionBulkProgressRetainedState(t, f)
	history := deletionBulkProgressHistory(t, f)
	for _, test := range []struct {
		name string
		auth organization.Authentication
	}{
		{"anonymous", organization.Authentication{TenantID: f.tenant}},
		{"unissued bearer", organization.Authentication{TenantID: f.tenant, Bearer: authentication.NewBearerCredential("not-an-issued-admin-bearer")}},
		{"provisioning bearer", organization.Authentication{TenantID: f.tenant, Bearer: provisioning.Bearer}},
		{"wrong tenant", organization.Authentication{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Bearer: f.admin.Bearer}},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := service.RunConnectionDeletionBulkProgress(f.ctx, test.auth, scope, deletionBulkWorkerKey(t, "bulk-worker-denied-"+strings.ReplaceAll(test.name, " ", "-")))
			if err == nil || result != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
				t.Fatal("denied caller advanced progress or changed retained deletion state", result, err)
			}
		})
	}
	for _, test := range []struct {
		name   string
		change func(*ConnectionDeletionBulkProgressScope)
	}{
		{"tenant", func(s *ConnectionDeletionBulkProgressScope) {
			s.Inventory.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ"
		}},
		{"organization", func(s *ConnectionDeletionBulkProgressScope) {
			s.Inventory.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg"
		}},
		{"provider", func(s *ConnectionDeletionBulkProgressScope) {
			s.Inventory.Connection.ProviderID = "bulk-worker-other-provider"
		}},
		{"connection", func(s *ConnectionDeletionBulkProgressScope) {
			s.Inventory.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw"
		}},
		{"cascade", func(s *ConnectionDeletionBulkProgressScope) { s.Inventory.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
		{"generation", func(s *ConnectionDeletionBulkProgressScope) { s.Inventory.Generation++ }},
		{"aggregate version", func(s *ConnectionDeletionBulkProgressScope) { s.Inventory.AggregateVersion++ }},
		{"trigger event", func(s *ConnectionDeletionBulkProgressScope) { s.Inventory.TriggerEventID = strings.Repeat("a", 64) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := scope
			test.change(&changed)
			result, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, changed, deletionBulkWorkerKey(t, "bulk-worker-changed-"+strings.ReplaceAll(test.name, " ", "-")))
			if err == nil || result != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
				t.Fatal("changed admission advanced progress or changed retained deletion state", result, err)
			}
		})
	}
	if result, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, identity.IdempotencyKey{}); err == nil || result != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history {
		t.Fatal("missing attempt key advanced the checkpoint", result, err)
	}
	policy := service.config.Authorization
	withoutWrite := *service
	denials := 0
	withoutWrite.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == "org:scim-write" {
			denials++
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		return policy.Decide(ctx, d)
	})
	key := deletionBulkWorkerKey(t, "bulk-worker-current-permission")
	if result, err := withoutWrite.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, key); !errors.As(err, new(identity.ForbiddenError)) || denials == 0 || result != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("current session without exact org:scim-write advanced progress", result, err)
	}
	original, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, key)
	if err != nil || original.Revision != 1 || original.CommandID == "" {
		t.Fatal("ordinary denial consumed the valid administrator's attempt key", original, err)
	}
	history = deletionBulkProgressHistory(t, f)
	denials = 0
	if result, err := withoutWrite.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, key); !errors.As(err, new(identity.ForbiddenError)) || denials == 0 || result != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("successful attempt replay bypassed current org:scim-write", result, err)
	}
}

func TestManagedConnectionDeletionBulkWorkerRecoversOriginalLostAcknowledgementAfterLaterProgress(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	first, blocked := managedDeletionBulkCommand(1), managedDeletionBulkCommand(2)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, first, []string{"succeeded"})
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, blocked, []string{"admitted"})
	originalKey := deletionBulkWorkerKey(t, "bulk-worker-lost-original-attempt")
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &deletionBulkProgressCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	if result, err := uncertain.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, originalKey); err == nil || result != (ConnectionDeletionBulkProgress{}) || !fault.hit.Load() {
		t.Fatal("actual original worker COMMIT acknowledgement was not lost", result, err)
	}
	original, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory)
	if err != nil || original.CommandID == "" || original != (ConnectionDeletionBulkProgress{Revision: 1, After: first, BlockedOn: blocked, CommandID: original.CommandID}) {
		t.Fatal("lost acknowledgement did not leave the exact original durable blocker", original, err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.bulk_children SET status='succeeded',result_code=204,result_resource_id=command_id WHERE parent_id=$1`, string(blocked)); err != nil {
		t.Fatal("finish original blocking child before retry", err)
	}
	nextScope := scope
	nextScope.ExpectedRevision = 1
	next, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, nextScope, deletionBulkWorkerKey(t, "bulk-worker-lost-next-attempt"))
	if err != nil || next.Revision != 2 || next.After != blocked || next.BlockedOn != "" || !next.Exhausted || next.CommandID == "" || next.CommandID == original.CommandID {
		t.Fatal("later attempt did not advance before retry of the lost acknowledgement", next, err)
	}
	history := deletionBulkProgressHistory(t, f)
	before := deletionBulkProgressRetainedState(t, f)
	for range 2 {
		if recovered, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, originalKey); err != nil || recovered != original {
			t.Fatal("original lost-acknowledgement key recovered current progress instead of its committed result", recovered, err)
		}
	}
	if current, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || current != next || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("original attempt recovery changed current progress or retained nonterminal deletion state", current, err)
	}
}
