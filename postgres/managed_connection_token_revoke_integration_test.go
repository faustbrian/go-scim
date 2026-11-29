//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"net"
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

type managedTokenRevokeAPI interface {
	PrepareConnectionTokenRevoke(context.Context, ConnectionTokenRevokePreparationRequest) (identity.Command, error)
	ConnectionTokenRevoke(context.Context, ConnectionTokenRevokeRequest) (ConnectionTokenRevokeResult, error)
}

func managedTokenRevokeSelection(t *testing.T, service *ManagedConnectionService) managedTokenRevokeAPI {
	t.Helper()
	selected, ok := any(service).(managedTokenRevokeAPI)
	if !ok {
		t.Fatal("native exact managed bearer revocation is unavailable")
	}
	return selected
}

func prepareManagedTokenRevoke(t *testing.T, f *managedConnectionAdminFixture, service *ManagedConnectionService, created ConnectionCreateResult) ConnectionTokenRevokeRequest {
	t.Helper()
	token := created.TokenID()
	if token == "" {
		t.Fatal("created bearer lacks exact token identity")
	}
	r := ConnectionTokenRevokePreparationRequest{Authentication: f.admin, ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version(), TokenID: token}
	command, err := managedTokenRevokeSelection(t, service).PrepareConnectionTokenRevoke(f.ctx, r)
	if err != nil || command == (identity.Command{}) {
		t.Fatal("prepare exact server-owned managed bearer revocation", err)
	}
	return ConnectionTokenRevokeRequest{Authentication: r.Authentication, ConnectionID: r.ConnectionID, ExpectedVersion: r.ExpectedVersion, TokenID: r.TokenID, Command: command}
}

func TestManagedConnectionTokenRevokeDeniesActualBearerAndReplaysOriginal(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	selected := managedTokenRevokeSelection(t, service)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "revoke-provider", "revoke-create"))
	if err != nil {
		t.Fatal(err)
	}
	user, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: created.Bearer, IdempotencyKey: "revoke-user", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"revoke-person"}`)})
	if err != nil || user.Status != 201 {
		t.Fatal("actual managed bearer provisioning", err)
	}
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	id := parseNativeUser(t, user).ID
	var userID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE resource_id=$1`, id).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	seedManagedWithdrawalMember(t, f, userID)
	seedManagedWithdrawalGrant(t, f, userID, string(created.Connection.Scope().ProviderID), string(created.Connection.Scope().ProviderConnectionID), id)
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "revoke-sibling", "revoke-sibling-create"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object('users',(SELECT jsonb_agg(to_jsonb(u)) FROM scim.users u),'memberships',(SELECT jsonb_agg(to_jsonb(m)) FROM organization.memberships m),'grants',(SELECT jsonb_agg(to_jsonb(g)) FROM organization.directory_membership_grants g),'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY connection_id) FROM scim.managed_connections m),'siblings',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c WHERE connection_id<>$1))::text`, string(created.Connection.Scope().ProviderConnectionID)).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := snapshot()
	request := prepareManagedTokenRevoke(t, f, service, created)
	get := scim.Request{Operation: scim.UserGet, Credential: created.Bearer, ResourceID: parseNativeUser(t, user).ID}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, get); err != nil || out.Status != 200 {
		t.Fatal("preparation withdrew current bearer", err)
	}
	result, err := selected.ConnectionTokenRevoke(f.ctx, request)
	if err != nil || result.Propagation != scim.Revoked {
		t.Fatal("original revocation did not commit", err)
	}
	out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, get)
	assertManagedReadDenial(t, out, err, 401)
	replayed, err := selected.ConnectionTokenRevoke(f.ctx, request)
	if err != nil || replayed != result {
		t.Fatal("same-command recovery lost original no-secret result", err)
	}
	var version, state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,state FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(request.ConnectionID)).Scan(&version, &state); err != nil || version != "2" || state != "revoked" {
		t.Fatal("revocation did not retain its connection with one new version", err)
	}
	if after := snapshot(); after != before {
		t.Fatal("individual token revocation changed directory contributions or sibling state")
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: sibling.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("revocation withdrew a sibling's genuine bearer", err)
	}
}

func TestManagedConnectionTokenRevokeExactPermissionAndChangedIntent(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "revoke-provider", "revoke-intent"))
	if err != nil {
		t.Fatal(err)
	}
	request := prepareManagedTokenRevoke(t, f, service, created)
	for _, change := range []func(*ConnectionTokenRevokeRequest){
		func(r *ConnectionTokenRevokeRequest) { r.Command = identity.Command{} },
		func(r *ConnectionTokenRevokeRequest) { r.ExpectedVersion++ },
		func(r *ConnectionTokenRevokeRequest) { id, _ := identity.NewSubjectID(); r.TokenID = scim.TokenID(id) },
		func(r *ConnectionTokenRevokeRequest) {
			id, _ := identity.NewSubjectID()
			r.ConnectionID = scim.ConnectionID(id)
		},
		func(r *ConnectionTokenRevokeRequest) {
			id, _ := identity.NewSubjectID()
			r.Authentication.TenantID = identity.TenantID(id)
		},
		func(r *ConnectionTokenRevokeRequest) {
			spec, _ := r.Command.Feature()
			spec.Fields[0].Value.Bytes[0] ^= 1
			r.Command, _ = identity.NewFeatureCommand(spec)
		},
	} {
		changed := request
		change(&changed)
		if out, err := managedTokenRevokeSelection(t, service).ConnectionTokenRevoke(f.ctx, changed); err == nil || out != (ConnectionTokenRevokeResult{}) {
			t.Fatal("changed intent executed the original revocation", err)
		}
	}
	policy := service.config.Authorization
	selected := *service
	var decisions atomic.Int32
	selected.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == "org:scim-credentials" {
			decisions.Add(1)
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		return policy.Decide(ctx, d)
	})
	if out, err := managedTokenRevokeSelection(t, &selected).ConnectionTokenRevoke(f.ctx, request); err == nil || out != (ConnectionTokenRevokeResult{}) || decisions.Load() != 1 {
		t.Fatal("generic org:scim-write substituted for exact credential permission", err)
	}
	if source, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil || source == nil {
		t.Fatal("denied or mismatched revocation withdrew bearer", err)
	}
	decisions.Store(0)
	selected.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == "org:scim-write" {
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		if d.Request.Action == "org:scim-credentials" {
			decisions.Add(1)
		}
		return policy.Decide(ctx, d)
	})
	if out, err := managedTokenRevokeSelection(t, &selected).ConnectionTokenRevoke(f.ctx, request); err != nil || out.Propagation != scim.Revoked || decisions.Load() < 2 {
		t.Fatal("exact current and final credential permission not enforced", err)
	}
}

func TestManagedConnectionTokenRevokeCompetesWithRotationOnSameToken(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "revoke-provider", "revoke-rotate"))
	if err != nil {
		t.Fatal(err)
	}
	revoke := prepareManagedTokenRevoke(t, f, service, created)
	rotate := prepareManagedRotation(t, f, service, created.Connection)
	var revoked ConnectionTokenRevokeResult
	var rotated ConnectionRotateResult
	var revokeErr, rotateErr error
	var group sync.WaitGroup
	start := make(chan struct{})
	group.Go(func() {
		<-start
		revoked, revokeErr = managedTokenRevokeSelection(t, service).ConnectionTokenRevoke(f.ctx, revoke)
	})
	group.Go(func() {
		<-start
		rotated, rotateErr = managedRotationSelection(t, service).ConnectionRotate(f.ctx, rotate)
	})
	close(start)
	group.Wait()
	var conflict identity.ConflictError
	if revokeErr == nil {
		if revoked.Propagation != scim.Revoked || !errors.As(rotateErr, &conflict) || rotated.Bearer.Token() != "" {
			t.Fatal("revocation winner did not exclude competing rotation", revokeErr, rotateErr)
		}
	} else if !errors.As(revokeErr, &conflict) || rotateErr != nil || rotated.Bearer.Token() == "" || rotated.Connection.Version() != 2 {
		t.Fatal("rotation winner did not exclude stale-token revocation", revokeErr, rotateErr)
	}
	if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err == nil {
		t.Fatal("competing commands retained predecessor access")
	}
	if rotated.Bearer.Token() != "" {
		if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, rotated.Bearer); err != nil {
			t.Fatal("stale-token revocation withdrew rotation successor", err)
		}
	}
}

func TestManagedConnectionTokenRevokeRequiredEffectsRollback(t *testing.T) {
	for _, table := range []string{"scim.connections", "audit.records", "public.outbox_messages"} {
		t.Run(table, func(t *testing.T) {
			f := newManagedConnectionAdminFixture(t)
			service, _ := newManagedConnectionWriteFixture(t, f)
			created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "revoke-provider", "revoke-rollback"))
			if err != nil {
				t.Fatal(err)
			}
			request := prepareManagedTokenRevoke(t, f, service, created)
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
			operation := "INSERT"
			if table == "scim.connections" {
				operation = "UPDATE"
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_revoke_failure() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned revoke failure reached'; RAISE EXCEPTION 'owned revoke failure'; END $f$; CREATE TRIGGER fixture_revoke_failure BEFORE `+operation+` ON `+table+` FOR EACH ROW EXECUTE FUNCTION scim.fixture_revoke_failure()`); err != nil {
				t.Fatal(err)
			}
			if out, err := managedTokenRevokeSelection(t, failing).ConnectionTokenRevoke(f.ctx, request); err == nil || out != (ConnectionTokenRevokeResult{}) || !reached.Load() {
				t.Fatal("required effect was not reached or exposed provisional success", err)
			}
			if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil {
				t.Fatal("rollback withdrew predecessor", err)
			}
			var effects int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-token-revoke' AND state='committed'`).Scan(&effects); err != nil || effects != 0 {
				t.Fatal("failed revocation committed its original journal", err)
			}
		})
	}
}

func TestManagedConnectionTokenRevokeLostCommitRecoversOriginal(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "revoke-provider", "revoke-lost"))
	if err != nil {
		t.Fatal(err)
	}
	request := prepareManagedTokenRevoke(t, f, service, created)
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
	if out, err := managedTokenRevokeSelection(t, uncertain).ConnectionTokenRevoke(f.ctx, request); err == nil || out != (ConnectionTokenRevokeResult{}) || !fault.hit.Load() {
		t.Fatal("actual revocation COMMIT acknowledgement was not lost", err)
	}
	if out, err := managedTokenRevokeSelection(t, service).ConnectionTokenRevoke(f.ctx, request); err != nil || out.Propagation != scim.Revoked {
		t.Fatal("lost COMMIT did not recover original no-secret state", err)
	}
	if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err == nil {
		t.Fatal("lost acknowledgement retained old bearer")
	}
	var committed, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-token-revoke' AND state='committed'),(SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-token-revoke' AND c.state='committed'),(SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-token-revoke' AND c.state='committed')`).Scan(&committed, &audits, &events); err != nil || committed != 1 || audits != 1 || events != 1 {
		t.Fatal("recovery duplicated or lost required committed effects", err)
	}
}

func ageManagedTokenRevokeSession(t *testing.T, f *managedConnectionAdminFixture, service *ManagedConnectionService, age time.Duration) {
	t.Helper()
	admin, err := service.authenticateManagedAdmin(f.ctx, f.admin)
	if err != nil {
		t.Fatal(err)
	}
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record FROM scim_admin_sessions.sessions WHERE tenant_id=$1 AND session_id=$2`, string(f.tenant), admin.spec.SessionID).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(wire, &record) != nil {
		t.Fatal("decode owned session fixture")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	at := now.Add(-age)
	metadata := admin.spec.Authentication
	metadata.Proof.IssuedAt, metadata.Proof.ExpiresAt = at.Add(-time.Second), at.Add(time.Minute)
	record["IssuedAt"], _ = json.Marshal(at)
	record["LastActivityAt"], _ = json.Marshal(now)
	record["Authentication"], _ = json.Marshal(metadata)
	wire, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	const layout = "2006-01-02T15:04:05.000000000Z"
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim_admin_sessions.families SET issued_at=$3 WHERE tenant_id=$1 AND family_id=$2`, string(f.tenant), admin.spec.FamilyID, at.Format(layout)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim_admin_sessions.sessions SET record=$3,expires_at=$4 WHERE tenant_id=$1 AND session_id=$2`, string(f.tenant), admin.spec.SessionID, wire, now.Add(30*time.Minute).Format(layout)); err != nil {
		t.Fatal(err)
	}
}

func TestManagedConnectionTokenRevokeRejectsAuthenticatedButStaleSession(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "revoke-provider", "revoke-stale"))
	if err != nil {
		t.Fatal(err)
	}
	request := prepareManagedTokenRevoke(t, f, service, created)
	ageManagedTokenRevokeSession(t, f, service, 16*time.Minute)
	admin, err := service.authenticateManagedAdmin(f.ctx, f.admin)
	if err != nil {
		t.Fatal("stale session fixture must remain currently authenticated", err)
	}
	lifetime, err := admin.session.Session.Lifetime(time.Now().UTC())
	if err != nil || lifetime.Fresh {
		t.Fatal("owned fixture did not distinguish freshness from validity", err)
	}
	selected := managedTokenRevokeSelection(t, service)
	if out, err := selected.ConnectionTokenRevoke(f.ctx, request); err == nil || out != (ConnectionTokenRevokeResult{}) {
		t.Fatal("stale current session revoked bearer", err)
	}
	if command, err := selected.PrepareConnectionTokenRevoke(f.ctx, ConnectionTokenRevokePreparationRequest{Authentication: f.admin, ConnectionID: request.ConnectionID, ExpectedVersion: request.ExpectedVersion, TokenID: request.TokenID}); err == nil || command != (identity.Command{}) {
		t.Fatal("stale session prepared original authority", err)
	}
	if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil {
		t.Fatal("stale denial changed bearer", err)
	}
}

func TestManagedConnectionTokenRevokeFinalOwnerAuthorityLossRollsBack(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "revoke-provider", "revoke-final"))
	if err != nil {
		t.Fatal(err)
	}
	request := prepareManagedTokenRevoke(t, f, service, created)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_revoke_authority_loss() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND user_id=$q$`+string(f.actor)+`$q$; RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned final authority loss reached'; RETURN NEW; END $f$; CREATE TRIGGER fixture_revoke_authority_loss AFTER UPDATE ON scim.connections FOR EACH ROW EXECUTE FUNCTION scim.fixture_revoke_authority_loss()`); err != nil {
		t.Fatal(err)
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
	if out, err := managedTokenRevokeSelection(t, selected).ConnectionTokenRevoke(f.ctx, request); err == nil || out != (ConnectionTokenRevokeResult{}) || !reached.Load() {
		t.Fatal("final same-Work authority loss did not abort provisional revocation", err)
	}
	if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil {
		t.Fatal("final authority rollback withdrew predecessor", err)
	}
	var role string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT role FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)).Scan(&role); err != nil || role != "owner" {
		t.Fatal("final denial left provisional organization change", err)
	}
}

func TestManagedConnectionTokenRevokeIssuedTokenLocatorCompatibility(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	request := managedConnectionCreateRequest(t, f, "revoke-provider", "revoke-locator")
	created, err := service.ConnectionCreate(f.ctx, request)
	if err != nil || created.TokenID() == "" {
		t.Fatal("issued bearer lacks public nonsecret locator", err)
	}
	replayed, err := service.ConnectionCreate(f.ctx, request)
	if err != nil || replayed.TokenID() != "" {
		t.Fatal("metadata replay fabricated token custody", err)
	}
	rotated, err := managedRotationSelection(t, service).ConnectionRotate(f.ctx, prepareManagedRotation(t, f, service, created.Connection))
	if err != nil || rotated.TokenID() == "" || rotated.TokenID() == created.TokenID() {
		t.Fatal("successor does not expose its distinct public nonsecret locator", err)
	}
	if (ConnectionCreateResult{}).TokenID() != "" || (ConnectionRotateResult{}).TokenID() != "" {
		t.Fatal("zero result has token custody")
	}
	// Keep the selected public methods usable without changing existing result
	// field layouts, including positional composite literals in public consumers.
	_ = ConnectionCreateResult{created.Connection, created.Bearer}
	_ = ConnectionRotateResult{rotated.Connection, rotated.PreviousCredentialID, rotated.PreviousBearerDisposition, rotated.Bearer}
}
