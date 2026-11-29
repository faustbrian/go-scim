//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionUpdateChangesProvisioningWithOriginalBearer(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-update-provider", "managed-update-create"))
	if err != nil {
		t.Fatal("create managed connection", err)
	}
	scope := created.Connection.Scope()
	// The shared native fixture also installs an unrelated configured tenant.
	// Profile reads must use the tenant of this managed connection.
	profileFixture := *f.nativeFixture
	profileFixture.config.Scope.TenantID = scope.TenantID
	type provisionedUser struct{ resourceID, userID string }
	provision := func(name, display string) provisionedUser {
		t.Helper()
		out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: created.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + name + `","displayName":"` + display + `"}`)})
		if err != nil || out.Status != 201 {
			t.Fatal("provision through original bearer", err)
		}
		user := provisionedUser{resourceID: parseNativeUser(t, out).ID}
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(f.tenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), user.resourceID).Scan(&user.userID); err != nil {
			t.Fatal("observe the exact provisioned resource and its native user", err)
		}
		return user
	}
	original := provision("before-mapping", "Not mapped")
	assertNativeMappedFields(t, &profileFixture, original.userID, "before-mapping", "")
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	seedManagedWithdrawalMember(t, f, original.userID)
	seedManagedWithdrawalGrant(t, f, original.userID, string(scope.ProviderID), string(scope.ProviderConnectionID), original.resourceID)
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-update-sibling", "managed-update-sibling-create"))
	if err != nil {
		t.Fatal(err)
	}
	preserved := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'credential',(SELECT jsonb_build_array(credential_id,encode(credential_digest,'hex'),expires_at,state,authority_version,organization_credential_version) FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2),
 'identity',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY resource_id) FROM scim.users u),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_membership_grants g),
 'siblings',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c WHERE connection_id<>$2))::text`, string(f.tenant), string(scope.ProviderConnectionID)).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := preserved()
	path, err := scim.ParseMappingPath("displayName", nil, f.config.Limits)
	if err != nil {
		t.Fatal(err)
	}
	entries := created.Connection.Mappings().Entries()
	entries = append(entries, scim.Mapping{Source: path, Target: f.config.DisplayNameField, Writable: true})
	mappings, err := scim.NewMappingSet(entries)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("managed-update-enable-display"))
	if err != nil {
		t.Fatal(err)
	}
	request := ConnectionUpdateRequest{Authentication: f.admin, OrganizationID: scope.OrganizationID, ProviderID: scope.ProviderID, ConnectionID: scope.ProviderConnectionID, ExpectedVersion: 1, Mappings: mappings, DeprovisionPolicy: scim.RemoveMembership, IdempotencyKey: key}
	updated, err := service.ConnectionUpdate(f.ctx, request)
	if err != nil || updated.Connection.Scope() != scope || updated.Connection.Version() != 2 || updated.Connection.DeprovisionPolicy() != scim.RemoveMembership {
		t.Fatal("update exact connection to mapped successor", err)
	}
	if preserved() != before {
		t.Fatal("mapping update changed bearer, directory data or sibling bindings")
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: sibling.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("mapping update withdrew sibling bearer", err)
	}
	after := provision("after-mapping", "Now mapped")
	assertNativeMappedFields(t, &profileFixture, after.userID, "after-mapping", "Now mapped")
	assertNativeMappedFields(t, &profileFixture, original.userID, "before-mapping", "")
	replayed, err := service.ConnectionUpdate(f.ctx, request)
	if err != nil || replayed.Connection.Version() != 2 || replayed.Connection.Scope() != scope {
		t.Fatal("keyed replay did not preserve original redacted successor", err)
	}
	reversed := mappings.Entries()
	slices.Reverse(reversed)
	request.Mappings, err = scim.NewMappingSet(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if replayed, err := service.ConnectionUpdate(f.ctx, request); err != nil || replayed.Connection.Version() != 2 {
		t.Fatal("equivalent mapping order did not recover original", err)
	}
	changed := request
	changed.Mappings = created.Connection.Mappings()
	var conflict identity.ConflictError
	if out, err := service.ConnectionUpdate(f.ctx, changed); !errors.As(err, &conflict) || out.Connection.Version() != 0 {
		t.Fatal("same key accepted changed mappings", err)
	}
	changed.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("managed-update-stale-version"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := service.ConnectionUpdate(f.ctx, changed); err == nil || out.Connection.Version() != 0 {
		t.Fatal("new key accepted stale expected version", err)
	}
	disable := changed
	disable.ExpectedVersion = 2
	disable.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("managed-update-disable-display"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := service.ConnectionUpdate(f.ctx, disable); err != nil || out.Connection.Version() != 3 {
		t.Fatal("disable optional mapping", err)
	}
	without := provision("without-mapping", "Projection only")
	assertNativeMappedFields(t, &profileFixture, without.userID, "without-mapping", "")
	assertNativeMappedFields(t, &profileFixture, after.userID, "after-mapping", "Now mapped")
	if replayed, err := service.ConnectionUpdate(f.ctx, request); err != nil || replayed.Connection.Version() != 2 || len(replayed.Connection.Mappings().Entries()) != 2 {
		t.Fatal("original replay was replaced by current mapping version", err)
	}
}

func managedUpdateRequest(t *testing.T, f *managedConnectionAdminFixture, record scim.ConnectionRecord, key string) ConnectionUpdateRequest {
	t.Helper()
	path, err := scim.ParseMappingPath("displayName", nil, f.config.Limits)
	if err != nil {
		t.Fatal(err)
	}
	mappings, err := scim.NewMappingSet(append(record.Mappings().Entries(), scim.Mapping{Source: path, Target: f.config.DisplayNameField, Writable: true}))
	if err != nil {
		t.Fatal(err)
	}
	idempotency, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	scope := record.Scope()
	return ConnectionUpdateRequest{Authentication: f.admin, OrganizationID: scope.OrganizationID, ProviderID: scope.ProviderID, ConnectionID: scope.ProviderConnectionID, ExpectedVersion: record.Version(), Mappings: mappings, DeprovisionPolicy: scim.RemoveMembership, IdempotencyKey: idempotency}
}

func TestManagedConnectionUpdateRejectsScopePolicyAndStaleAuthority(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "update-denied", "update-denied-create"))
	if err != nil {
		t.Fatal(err)
	}
	request := managedUpdateRequest(t, f, created.Connection, "update-denied-key")
	for _, change := range []func(*ConnectionUpdateRequest){
		func(r *ConnectionUpdateRequest) { r.ProviderID = "foreign-provider" },
		func(r *ConnectionUpdateRequest) { r.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAQ" },
		func(r *ConnectionUpdateRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAQ" },
		func(r *ConnectionUpdateRequest) { r.Authentication.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" },
		func(r *ConnectionUpdateRequest) { r.ExpectedVersion = 0 },
		func(r *ConnectionUpdateRequest) { r.ExpectedVersion++ },
		func(r *ConnectionUpdateRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		func(r *ConnectionUpdateRequest) { r.DeprovisionPolicy = scim.Suspend },
		func(r *ConnectionUpdateRequest) { r.DeprovisionPolicy = scim.DeleteIdentity },
		func(r *ConnectionUpdateRequest) { r.Mappings = scim.MappingSet{} },
	} {
		changed := request
		change(&changed)
		if out, err := service.ConnectionUpdate(f.ctx, changed); err == nil || out.Connection.Version() != 0 {
			t.Fatal("invalid scope, policy or precondition changed managed mapping", err)
		}
	}
	policy := service.config.Authorization
	selected := *service
	selected.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == "org:scim-write" {
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		return policy.Decide(ctx, d)
	})
	if out, err := selected.ConnectionUpdate(f.ctx, request); err == nil || out.Connection.Version() != 0 {
		t.Fatal("missing exact org:scim-write allowed update", err)
	}
	ageManagedTokenRevokeSession(t, f, service, 16*time.Minute)
	if out, err := service.ConnectionUpdate(f.ctx, request); err == nil || out.Connection.Version() != 0 {
		t.Fatal("authenticated stale session updated mappings", err)
	}
	if source, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil || source.config().DisplayNameField != "" || source.config().ConnectionVersion != 1 {
		t.Fatal("denials changed actual native mapping or bearer", err)
	}
}

func TestManagedConnectionUpdateLostCommitRecoversOriginal(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "update-lost", "update-lost-create"))
	if err != nil {
		t.Fatal(err)
	}
	request := managedUpdateRequest(t, f, created.Connection, "update-lost-key")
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
	if out, err := uncertain.ConnectionUpdate(f.ctx, request); err == nil || out.Connection.Version() != 0 || !fault.hit.Load() {
		t.Fatal("actual update COMMIT acknowledgement was not lost", err)
	}
	for range 2 {
		if out, err := service.ConnectionUpdate(f.ctx, request); err != nil || out.Connection.Version() != 2 || len(out.Connection.Mappings().Entries()) != 2 {
			t.Fatal("lost COMMIT did not recover original metadata-only mapping", err)
		}
	}
	var committed, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-update' AND state='committed'),(SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-update' AND c.state='committed'),(SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-update' AND c.state='committed')`).Scan(&committed, &audits, &events); err != nil || committed != 1 || audits != 1 || events != 1 {
		t.Fatal("recovery duplicated or lost required committed effects", err)
	}
	if source, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil || source.config().DisplayNameField != f.config.DisplayNameField || source.config().ConnectionVersion != 2 {
		t.Fatal("lost acknowledgement did not retain same-bearer native mapping", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)); err != nil {
		t.Fatal(err)
	}
	if out, err := service.ConnectionUpdate(f.ctx, request); err == nil || out.Connection.Version() != 0 {
		t.Fatal("withdrawn administrator recovered protected original metadata", err)
	}
}

func TestManagedConnectionUpdateRequiredEffectsAndFinalAuthorityRollback(t *testing.T) {
	for _, table := range []string{"scim.connections", "scim.managed_connections", "audit.records", "public.outbox_messages", "final-authority"} {
		t.Run(table, func(t *testing.T) {
			f := newManagedConnectionAdminFixture(t)
			service, _ := newManagedConnectionWriteFixture(t, f)
			created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "update-rollback", "update-rollback-create"))
			if err != nil {
				t.Fatal(err)
			}
			request := managedUpdateRequest(t, f, created.Connection, "update-rollback-key")
			operation, target := "INSERT", table
			if table == "scim.connections" || table == "scim.managed_connections" {
				operation = "UPDATE"
			}
			body := `RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned update failure reached'; RAISE EXCEPTION 'owned update failure';`
			if table == "final-authority" {
				operation, target = "UPDATE", "scim.connections"
				body = `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND user_id=$q$` + string(f.actor) + `$q$; RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned update authority loss reached'; RETURN NEW;`
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_update_failure() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN `+body+` END $f$; CREATE TRIGGER fixture_update_failure AFTER `+operation+` ON `+target+` FOR EACH ROW EXECUTE FUNCTION scim.fixture_update_failure()`); err != nil {
				t.Fatal(err)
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
			if out, err := failing.ConnectionUpdate(f.ctx, request); err == nil || out.Connection.Version() != 0 || !reached.Load() {
				t.Fatal("required update effect or final authority denial not reached", err)
			}
			if source, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil || source.config().ConnectionVersion != 1 || source.config().DisplayNameField != "" {
				t.Fatal("rollback changed original bearer or native mapping", err)
			}
			var committed int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-update' AND state='committed'`).Scan(&committed); err != nil || committed != 0 {
				t.Fatal("failed mapping update committed journal effects", err)
			}
			var role string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT role FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)).Scan(&role); err != nil || role != "owner" {
				t.Fatal("rollback lost original administrator authority", err)
			}
		})
	}
}

func TestManagedConnectionUpdateChangedOriginalAuthorityDeniesReplay(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "update-original-authority", "update-original-authority-create"))
	if err != nil {
		t.Fatal(err)
	}
	request := managedUpdateRequest(t, f, created.Connection, "update-original-authority-key")
	if out, err := service.ConnectionUpdate(f.ctx, request); err != nil || out.Connection.Version() != 2 {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)); err != nil {
		t.Fatal(err)
	}
	if out, err := service.ConnectionUpdate(f.ctx, request); err == nil || out.Connection.Version() != 0 {
		t.Fatal("still-authorized but changed original authority disclosed protected replay", err)
	}
}

func TestManagedConnectionUpdateCompetesWithRotationOnOriginalVersion(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "update-competing", "update-competing-create"))
	if err != nil {
		t.Fatal(err)
	}
	request := managedUpdateRequest(t, f, created.Connection, "update-competing-key")
	rotation := prepareManagedRotation(t, f, service, created.Connection)
	var updated ConnectionUpdateResult
	var rotated ConnectionRotateResult
	var updateErr, rotationErr error
	var group sync.WaitGroup
	start := make(chan struct{})
	group.Go(func() {
		<-start
		updated, updateErr = service.ConnectionUpdate(f.ctx, request)
	})
	group.Go(func() {
		<-start
		rotated, rotationErr = service.ConnectionRotate(f.ctx, rotation)
	})
	close(start)
	group.Wait()
	if updateErr == nil {
		if updated.Connection.Version() != 2 || rotationErr == nil || rotated.Bearer.Token() != "" {
			t.Fatal("mapping winner did not exclude stale rotation", updateErr, rotationErr)
		}
		if source, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil || source.config().DisplayNameField != f.config.DisplayNameField {
			t.Fatal("winning mapping lost original bearer or native fields", err)
		}
	} else {
		if rotationErr != nil || rotated.Bearer.Token() == "" || rotated.Connection.Version() != 2 {
			t.Fatal("competing original commands did not produce exactly one winner", updateErr, rotationErr)
		}
		if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err == nil {
			t.Fatal("rotation retained old bearer")
		}
		if source, err := service.loadManagedProvisioning(f.ctx, f.tenant, rotated.Bearer); err != nil || source.config().DisplayNameField != "" {
			t.Fatal("failed mapping changed rotation successor", err)
		}
	}
}
