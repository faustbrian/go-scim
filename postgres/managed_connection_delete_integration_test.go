//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeleteCommitsPendingDenialAndRecoversOriginal(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "delete-provider", "delete-create"))
	if err != nil {
		t.Fatal("create the managed connection to delete", err)
	}
	scope := created.Connection.Scope()
	user, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: created.Bearer, IdempotencyKey: "delete-user",
		ContentType: "application/scim+json",
		Body:        []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"delete-retained-person"}`),
	})
	if err != nil || user.Status != 201 {
		t.Fatal("provision a retained user through the real managed bearer", err)
	}
	resourceID := parseNativeUser(t, user).ID
	var userID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
		string(f.tenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID).Scan(&userID); err != nil {
		t.Fatal("resolve the real provisioned user", err)
	}
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	seedManagedWithdrawalMember(t, f, userID)
	seedManagedWithdrawalGrant(t, f, userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID)
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "delete-sibling", "delete-sibling-create"))
	if err != nil {
		t.Fatal("create an independently usable sibling", err)
	}
	preserved := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'identity',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_membership_grants g),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'siblings',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c WHERE connection_id<>$1))::text`,
			string(scope.ProviderConnectionID)).Scan(&state); err != nil {
			t.Fatal("snapshot users, organization contributions and sibling connections", err)
		}
		return state
	}
	before := preserved()
	request := ConnectionDeleteRequest{Authentication: f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: scope.ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
	}}
	result, err := service.ConnectionDelete(f.ctx, request)
	if err != nil || result.Validate() != nil || !result.Deletion.LocalAuthorityDenied ||
		result.Deletion.Cascade.Status != organization.CascadeDeletionPending || result.Deletion.Cascade.Generation != 1 {
		t.Fatal("delete did not return valid generation-one pending local denial", err)
	}
	cascadeID := string(result.Deletion.Cascade.CascadeID)
	if parsed, err := identity.ParseSubjectID(cascadeID); err != nil || string(parsed) != cascadeID {
		t.Fatal("delete did not return a canonical cascade identity", err)
	}
	var version, state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,state FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
		string(f.tenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID)).Scan(&version, &state); err != nil || version != "2" || state != "deletion-pending" {
		t.Fatal("delete did not commit one distinct deletion-pending successor", err)
	}
	if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err == nil {
		t.Fatal("the retained original bearer still resolves after deletion admission")
	}
	out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: created.Bearer, ResourceID: resourceID})
	assertManagedReadDenial(t, out, err, 401)
	out, err = service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: created.Bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"must-not-provision"}`),
	})
	assertManagedReadDenial(t, out, err, 401)
	if after := preserved(); after != before {
		t.Fatal("pending admission changed users, selected organization memberships, mappings or siblings")
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: sibling.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("deletion admission denied an unrelated sibling bearer", err)
	}
	for range 2 {
		replayed, err := service.ConnectionDelete(f.ctx, request)
		if err != nil || !reflect.DeepEqual(replayed, result) {
			t.Fatal("an exact semantic repeat did not recover the original pending cascade", err)
		}
	}
	changed := request
	changed.Selector.ExpectedVersion++
	if out, err := service.ConnectionDelete(f.ctx, changed); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
		t.Fatal("the pending successor version was accepted as a replacement deletion", err)
	}
	var cascades, commands, events, audits int
	var original bool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_cascades),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete' AND state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed'),
 EXISTS(SELECT 1 FROM scim.connection_delete_cascades d JOIN identity.commands c
 ON c.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
 WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.provider_id=$3 AND d.connection_id=$4
 AND d.cascade_id=$5 AND d.generation=1 AND d.aggregate_version=2 AND d.state='pending'
 AND c.purpose='identity.scim.connection-delete' AND c.state='committed')`,
		string(f.tenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), cascadeID).
		Scan(&cascades, &commands, &events, &audits, &original)
	if err != nil || cascades != 1 || commands != 1 || events != 1 || audits != 1 || !original {
		t.Fatal("semantic repeats duplicated or lost the original durable cascade, command, event or audit", err)
	}
	var holdUnassessed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT legal_hold IS NULL FROM scim.connection_delete_cascades WHERE cascade_id=$1`, cascadeID).Scan(&holdUnassessed); err != nil || !holdUnassessed {
		t.Fatal("disable-first admission asserted a legal-hold fact without an authority observation", err)
	}
	var payload []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.payload
 FROM scim.connection_delete_cascades d JOIN public.outbox_messages m ON m.id=d.trigger_event_id
 WHERE d.cascade_id=$1 AND m.topic='scim_connection.deletion_requested.v1'`, cascadeID).Scan(&payload); err != nil {
		t.Fatal("pending admission did not retain its exact deletion-requested event", err)
	}
	var event struct {
		Cascade    string `json:"cascade_id"`
		Generation string `json:"cascade_generation"`
		Connection string `json:"subject_id"`
		Before     string `json:"before_version"`
		After      string `json:"after_version"`
	}
	if err := json.Unmarshal(payload, &event); err != nil || event.Cascade != cascadeID || event.Generation != "1" ||
		event.Connection != string(scope.ProviderConnectionID) || event.Before != "1" || event.After != "2" {
		t.Fatal("durable outbox lost the exact connection or admitted cascade binding", err)
	}
	if after := preserved(); after != before {
		t.Fatal("semantic repeats changed retained directory data or siblings")
	}
}

func TestManagedConnectionDeleteRejectsChangedScopeAndStaleVersion(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "delete-scope-provider", "delete-scope-create"))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := managedRotationSelection(t, service).ConnectionRotate(f.ctx, prepareManagedRotation(t, f, service, created.Connection))
	if err != nil || rotated.Connection.Version() != 2 {
		t.Fatal("advance the connection through a real administrator rotation", err)
	}
	request := ConnectionDeleteRequest{Authentication: f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: rotated.Connection.Version(),
	}}
	for _, tc := range []struct {
		name   string
		change func(*ConnectionDeleteRequest)
	}{
		{"stale version", func(r *ConnectionDeleteRequest) { r.Selector.ExpectedVersion = created.Connection.Version() }},
		{"future version", func(r *ConnectionDeleteRequest) { r.Selector.ExpectedVersion++ }},
		{"wrong tenant", func(r *ConnectionDeleteRequest) { r.Authentication.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
		{"missing connection", func(r *ConnectionDeleteRequest) { r.Selector.ConnectionID = "AAAAAAAAAAAAAAAAAAAABA" }},
		{"missing session", func(r *ConnectionDeleteRequest) {
			r.Authentication = organization.Authentication{TenantID: r.Authentication.TenantID}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := request
			tc.change(&changed)
			out, err := service.ConnectionDelete(f.ctx, changed)
			if err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
				t.Fatal("a mismatched selector or authentication admitted deletion", err)
			}
			if tc.name == "stale version" || tc.name == "future version" {
				var conflict identity.ConflictError
				if !errors.As(err, &conflict) {
					t.Fatal("authorized version mismatch lost its conflict classification", err)
				}
			}
			if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: rotated.Bearer}); err != nil || out.Status != 200 {
				t.Fatal("denied deletion changed the current bearer", err)
			}
		})
	}
	var cascades, commands, events, audits int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_cascades),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete' AND state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed')`).Scan(&cascades, &commands, &events, &audits)
	if err != nil || cascades != 0 || commands != 0 || events != 0 || audits != 0 {
		t.Fatal("a denied deletion persisted pending admission or committed effects", err)
	}
	if out, err := service.ConnectionDelete(f.ctx, request); err != nil || out.Validate() != nil || out.Deletion.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("denied requests prevented the exact current request from succeeding", err)
	}
}

func TestManagedConnectionDeleteRequiredEventFailureRollsBackAdmission(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "delete-rollback-provider", "delete-rollback-create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_delete_event_failure() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned deletion event failure reached';
 RAISE EXCEPTION 'owned deletion event failure'; END $f$;
 CREATE TRIGGER fixture_delete_event_failure BEFORE INSERT ON public.identity_outbox_bindings
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_delete_event_failure()`); err != nil {
		t.Fatal("install failure at the real required event boundary", err)
	}
	reached := new(atomic.Bool)
	failing := managedRotationOnPool(t, f, service, func(c *database.PoolConfig) error {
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
	if out, err := failing.ConnectionDelete(f.ctx, request); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) || !reached.Load() {
		t.Fatal("required event failure was not reached or exposed provisional success", err)
	}
	var version, state string
	var cascades, commands, audits int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,state,
 (SELECT count(*) FROM scim.connection_delete_cascades),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete' AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed')
 FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(request.Selector.ConnectionID)).Scan(&version, &state, &cascades, &commands, &audits)
	if err != nil || version != "1" || state != "active" || cascades != 0 || commands != 0 || audits != 0 {
		t.Fatal("required event failure left a pending connection, cascade or committed effect", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("rolled-back deletion withdrew the original bearer", err)
	}
}

func TestManagedConnectionDeleteRequiresExactPermissionAndAcceptsRevokedBearer(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "delete-revoked-provider", "delete-revoked-create"))
	if err != nil {
		t.Fatal(err)
	}
	req := ConnectionDeleteRequest{Authentication: f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
	}}
	withoutWrite := *service
	policy := service.config.Authorization
	var denials int
	withoutWrite.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == "org:scim-write" {
			denials++
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		return policy.Decide(ctx, d)
	})
	var forbidden identity.ForbiddenError
	if out, err := withoutWrite.ConnectionDelete(f.ctx, req); !errors.As(err, &forbidden) || denials != 1 || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
		t.Fatal("deletion accepted authorization without org:scim-write", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("denied delete withdrew the bearer", err)
	}
	revoke := prepareManagedTokenRevoke(t, f, service, created)
	if out, err := service.ConnectionTokenRevoke(f.ctx, revoke); err != nil || out.Propagation != scim.Revoked {
		t.Fatal("prepare the independent revoked predecessor", err)
	}
	req.Selector.ExpectedVersion++
	out, err := service.ConnectionDelete(f.ctx, req)
	if err != nil || out.Validate() != nil || out.Deletion.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("a revoked bearer prevented its separate exact deletion", err)
	}
	var version, state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,state FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(req.Selector.ConnectionID)).Scan(&version, &state); err != nil || version != "3" || state != "deletion-pending" {
		t.Fatal("deleting an already revoked binding did not advance to the pending successor", err)
	}
}
