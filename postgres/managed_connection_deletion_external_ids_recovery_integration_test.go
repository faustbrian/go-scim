//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

func TestManagedConnectionDeletionExternalIDsRollBackEarlierChunks(t *testing.T) {
	v := newManagedDeletionExternalIDFixture(t)
	groups := seedManagedDeletionExternalIDProjections(t, v, v.scope.Connection, 0, 8, 2700)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "external-ids-rollback-clear")
	request := ConnectionDeletionExternalIDDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	first, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "external-ids-rollback-users"))
	assertManagedDeletionExternalIDPage(t, first, err, 1, clear.Revision, 0, 0, false)
	request.ExpectedRevision = first.Revision
	// The first four Group rewrites occur before decoding this row in chunk two.
	broken := groups[4]
	groups[4].original = bytes.Replace(broken.original, []byte(`"ExternalID":`), []byte(`"UnknownField":`), 1)
	writeProjection := func(wire []byte) {
		t.Helper()
		result, err := v.f.pool.Raw().Exec(v.f.ctx, `UPDATE scim.groups SET resource=$6
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
			string(broken.scope.TenantID), string(broken.scope.OrganizationID), string(broken.scope.ProviderID),
			string(broken.scope.ProviderConnectionID), broken.id, wire)
		if err != nil || result.RowsAffected() != 1 {
			t.Fatal("set exact test projection bytes", err)
		}
	}
	writeProjection(groups[4].original)
	out, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "external-ids-rollback-malformed-groups"))
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || out != (ConnectionDeletionExternalIDDispositionResult{}) {
		t.Fatal("malformed second chunk did not fail closed", err)
	}
	assertManagedDeletionExternalIDProjections(t, v, groups, 0, 0)
	assertManagedDeletionExternalIDEffects(t, v, []ConnectionDeletionExternalIDDispositionResult{first})
	writeProjection(broken.original)
	groups[4] = broken
	out, err = v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "external-ids-rollback-repaired-groups"))
	assertManagedDeletionExternalIDPage(t, out, err, 2, clear.Revision, 8, 8, true)
	assertManagedDeletionExternalIDProjections(t, v, groups, 0, 8)
	assertManagedDeletionExternalIDEffects(t, v, []ConnectionDeletionExternalIDDispositionResult{first, out})
}

type externalIDDispositionCommitFaultConn struct{ *nativeFaultConn }

func (c *externalIDDispositionCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_external_id_progress")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionExternalIDsRecoverLostCommitAfterNewerHold(t *testing.T) {
	v := newManagedDeletionExternalIDFixture(t)
	users := seedManagedDeletionExternalIDProjections(t, v, v.scope.Connection, 1, 0, 2800)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "external-ids-lost-commit-clear")
	request := ConnectionDeletionExternalIDDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &externalIDDispositionCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "external-ids-lost-commit-original")
	out, err := uncertain.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || out != (ConnectionDeletionExternalIDDispositionResult{}) || !fault.hit.Load() {
		t.Fatal("lost COMMIT disclosed success or lost command custody", err)
	}
	want := ConnectionDeletionExternalIDDispositionResult{CommandID: unknown.CommandID, Revision: 1, HoldRevision: clear.Revision, Processed: 1, Changed: 1}
	assertManagedDeletionExternalIDProjections(t, v, users, 1, 0)
	assertManagedDeletionExternalIDEffects(t, v, []ConnectionDeletionExternalIDDispositionResult{want})
	v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "external-ids-lost-commit-hold")
	v.authorizedHoldRevision = clear.Revision
	for range 2 {
		out, err = v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request, key)
		if err != nil || out != want {
			t.Fatal("retry did not recover the original committed page after a newer hold", err)
		}
		assertManagedDeletionExternalIDProjections(t, v, users, 1, 0)
		assertManagedDeletionExternalIDEffects(t, v, []ConnectionDeletionExternalIDDispositionResult{want})
	}
}
