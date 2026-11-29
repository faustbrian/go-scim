//go:build integration

package scimpostgres

import (
	"context"
	"net"
	"reflect"
	"sync/atomic"
	"testing"

	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeleteLostCommitRecoversOriginalCascade(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "delete-lost-provider", "delete-lost-create"))
	if err != nil {
		t.Fatal("create the managed connection to delete", err)
	}
	scope := created.Connection.Scope()
	request := ConnectionDeleteRequest{Authentication: f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: scope.ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
	}}
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f, service, func(c *database.PoolConfig) error {
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &managedRotationFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	if out, err := uncertain.ConnectionDelete(f.ctx, request); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) || !fault.hit.Load() {
		t.Fatal("actual deletion COMMIT acknowledgement was not lost or exposed provisional success", err)
	}

	committed := func() (string, string) {
		t.Helper()
		var cascadeID, snapshot string
		var cascades, commands, events, audits int
		var original bool
		err := f.pool.Raw().QueryRow(f.ctx, `SELECT d.cascade_id,
 jsonb_build_object('connection',to_jsonb(c),'cascade',to_jsonb(d))::text,
 (SELECT count(*) FROM scim.connection_delete_cascades),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete' AND state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands j USING(command_id) WHERE j.purpose='identity.scim.connection-delete' AND j.state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands j USING(command_id) WHERE j.purpose='identity.scim.connection-delete' AND j.state='committed'),
 c.version=2 AND c.state='deletion-pending' AND d.generation=1 AND d.aggregate_version=2 AND d.state='pending'
 AND c.command_id=d.command_id AND EXISTS(SELECT 1 FROM identity.commands j
 WHERE j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
 AND j.purpose='identity.scim.connection-delete' AND j.state='committed')
 FROM scim.connections c JOIN scim.connection_delete_cascades d
 USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4`,
			string(f.tenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID)).
			Scan(&cascadeID, &snapshot, &cascades, &commands, &events, &audits, &original)
		if err != nil || cascadeID == "" || cascades != 1 || commands != 1 || events != 1 || audits != 1 || !original {
			t.Fatal("lost acknowledgement did not retain exactly one original committed admission, event and audit", err)
		}
		return cascadeID, snapshot
	}
	cascadeID, beforeRetry := committed()
	if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err == nil {
		t.Fatal("lost acknowledgement retained the original bearer")
	}
	out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer})
	assertManagedReadDenial(t, out, err, 401)

	recovered, err := service.ConnectionDelete(f.ctx, request)
	if err != nil || recovered.Validate() != nil || !recovered.Deletion.LocalAuthorityDenied ||
		string(recovered.Deletion.Cascade.CascadeID) != cascadeID || recovered.Deletion.Cascade.Generation != 1 ||
		recovered.Deletion.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("exact retry did not recover the original committed pending cascade", err)
	}
	replayed, err := service.ConnectionDelete(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replayed, recovered) {
		t.Fatal("semantic repeat changed the recovered original result", err)
	}
	if afterCascadeID, afterRetry := committed(); afterCascadeID != cascadeID || afterRetry != beforeRetry {
		t.Fatal("recovery changed the committed connection or original cascade")
	}
	out, err = service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer})
	assertManagedReadDenial(t, out, err, 401)
}

func TestManagedConnectionDeleteFinalOwnerAuthorityLossRollsBack(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "delete-owner-provider", "delete-owner-create"))
	if err != nil {
		t.Fatal("create the managed connection to delete", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_delete_authority_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND user_id=$q$`+string(f.actor)+`$q$;
 RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned final deletion authority loss reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_delete_authority_loss AFTER UPDATE ON scim.connections
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_delete_authority_loss()`); err != nil {
		t.Fatal("install owner-authority loss after the real connection update", err)
	}
	reached := new(atomic.Bool)
	selected := managedRotationOnPool(t, f, service, func(c *database.PoolConfig) error {
		c.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		c.ConnConfig.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) {
			if n.Code == "PZ001" {
				reached.Store(true)
			}
		}
		return nil
	})
	request := ConnectionDeleteRequest{Authentication: f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
	}}
	if out, err := selected.ConnectionDelete(f.ctx, request); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) || !reached.Load() {
		t.Fatal("final same-Work owner-authority loss did not abort provisional deletion", err)
	}
	var version, state, role string
	var cascades, commands, events, audits int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT c.version::text,c.state,m.role,
 (SELECT count(*) FROM scim.connection_delete_cascades),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete' AND state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands j USING(command_id) WHERE j.purpose='identity.scim.connection-delete' AND j.state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands j USING(command_id) WHERE j.purpose='identity.scim.connection-delete' AND j.state='committed')
 FROM scim.connections c JOIN organization.memberships m USING(tenant_id,organization_id)
 WHERE c.tenant_id=$1 AND c.connection_id=$2 AND m.user_id=$3`,
		string(f.tenant), string(request.Selector.ConnectionID), string(f.actor)).
		Scan(&version, &state, &role, &cascades, &commands, &events, &audits)
	if err != nil || version != "1" || state != "active" || role != "owner" || cascades != 0 || commands != 0 || events != 0 || audits != 0 {
		t.Fatal("final denial left provisional connection, owner-authority, cascade or committed effects", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("rolled-back deletion withdrew the original bearer", err)
	}
}
