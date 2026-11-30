//go:build integration

package scimpostgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	authenticationproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionUpdateCookieRequiresOriginalSynchronizer(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-update", "cookie-update-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	for _, invalid := range [][]session.CSRFKey{nil, {{}}, {key, key}} {
		if updater, err := NewManagedConnectionCookieUpdater(service, invalid); err == nil || updater != nil {
			t.Fatal("invalid retained synchronizer keys were accepted")
		}
	}
	tooMany := make([]session.CSRFKey, 65)
	for i := range tooMany {
		tooMany[i], err = session.NewCSRFKey(uint32(i+1), []byte("managed-update-cookie-bounded-test-key"))
		if err != nil {
			t.Fatal(err)
		}
	}
	if updater, err := NewManagedConnectionCookieUpdater(service, tooMany); err == nil || updater != nil {
		t.Fatal("unbounded retained synchronizer key ring was accepted")
	}
	retained := []session.CSRFKey{key}
	updater, err := NewManagedConnectionCookieUpdater(service, retained)
	if err != nil {
		t.Fatal(err)
	}
	retained[0] = session.CSRFKey{}
	request := managedUpdateRequest(t, f, created.Connection, "cookie-update-key")
	request.Authentication = auth
	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	countKeys := func() int {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.scim.connection-update'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	for _, candidate := range []session.CSRFToken{{}, wrong} {
		if actor, err := updater.ConnectionUpdateCookieRateActor(f.ctx, auth, candidate); err == nil || actor != "" {
			t.Fatal("invalid synchronizer acquired a pre-quota actor", err)
		}
		if out, err := updater.ConnectionUpdateCookie(f.ctx, request, candidate); err == nil || out.Connection.Version() != 0 || countKeys() != 0 {
			t.Fatal("invalid synchronizer reserved an original update key", err)
		}
	}
	if actor, err := updater.ConnectionUpdateCookieRateActor(f.ctx, auth, token); err != nil || actor != f.actor || countKeys() != 0 {
		t.Fatal("current cookie synchronizer did not resolve actor without reservation", err)
	}
	for range 2 {
		if out, err := updater.ConnectionUpdateCookie(f.ctx, request, token); err != nil || out.Connection.Version() != 2 || out.Connection.Scope() != created.Connection.Scope() {
			t.Fatal("issued cookie did not commit or recover original mapping update", err)
		}
	}
	if countKeys() != 1 {
		t.Fatal("cookie replay duplicated update admission")
	}
	if out, err := updater.ConnectionUpdateCookie(f.ctx, request, wrong); err == nil || out.Connection.Version() != 0 {
		t.Fatal("wrong synchronizer recovered a committed mapping update", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim_admin_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=(SELECT record->>'SessionID' FROM scim_admin_sessions.sessions WHERE tenant_id=$1 AND record->>'Schema'='2')`, string(f.tenant)); err != nil {
		t.Fatal(err)
	}
	if out, err := updater.ConnectionUpdateCookie(f.ctx, request, token); err == nil || out.Connection.Version() != 0 {
		t.Fatal("withdrawn cookie recovered protected update metadata", err)
	}
}

func TestManagedConnectionUpdateCookieCannotRecoverBearerIntent(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-transport", "cookie-transport-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	request := managedUpdateRequest(t, f, created.Connection, "shared-transport-key")
	request.Authentication = auth
	if out, err := service.ConnectionUpdate(f.ctx, request); err != nil || out.Connection.Version() != 2 {
		t.Fatal("same otherwise-valid authority could not establish bearer original", err)
	}
	updater, err := NewManagedConnectionCookieUpdater(service, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	var conflict identity.ConflictError
	if out, err := updater.ConnectionUpdateCookie(f.ctx, request, token); !errors.As(err, &conflict) || out.Connection.Version() != 0 {
		t.Fatal("cookie route recovered bearer original with same actor and raw key", err)
	}
}

func TestManagedConnectionUpdateCookieFinalSessionChangeRollsBack(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-rollback", "cookie-rollback-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_cookie_session_loss() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN UPDATE scim_admin_sessions.sessions SET state='revoked' WHERE tenant_id=NEW.tenant_id AND record->>'Schema'='2'; RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='cookie session loss reached'; RETURN NEW; END $f$; CREATE TRIGGER fixture_cookie_session_loss AFTER UPDATE ON scim.connections FOR EACH ROW EXECUTE FUNCTION scim.fixture_cookie_session_loss()`); err != nil {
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
	updater, err := NewManagedConnectionCookieUpdater(failing, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	request := managedUpdateRequest(t, f, created.Connection, "cookie-rollback-key")
	request.Authentication = auth
	if out, err := updater.ConnectionUpdateCookie(f.ctx, request, token); err == nil || out.Connection.Version() != 0 || !reached.Load() {
		t.Fatal("late original-session invalidation did not reject update", err)
	}
	if source, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil || source.config().ConnectionVersion != 1 || source.config().DisplayNameField != "" {
		t.Fatal("failed cookie update retained mapping effects", err)
	}
	var committed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-update' AND state='committed'`).Scan(&committed); err != nil || committed != 0 {
		t.Fatal("failed cookie update committed a journal result", err)
	}
}

type managedUpdateCookieProofSource struct {
	record authenticationproof.SignedSignInRecord
}

func (*managedUpdateCookieProofSource) CurrentValidity(context.Context, authenticationproof.ValidityRequest) (authenticationproof.SignedValidityEvidence, error) {
	return authenticationproof.SignedValidityEvidence{}, errors.New("unused")
}
func (*managedUpdateCookieProofSource) PermanentAuthentication(context.Context, authenticationproof.ProofID) (authenticationproof.SignedAuthenticationRecord, error) {
	return authenticationproof.SignedAuthenticationRecord{}, errors.New("unused")
}
func (s *managedUpdateCookieProofSource) SignInAuthentication(context.Context, authenticationproof.ProofID) (authenticationproof.SignedSignInRecord, error) {
	return s.record, nil
}

// Issue through the real native owner: a seeded tokenless record cannot prove
// that cookie credential reads preserve the issuance synchronizer state.
func issueManagedUpdateCookie(t *testing.T, f *managedConnectionAdminFixture) (organization.Authentication, session.CSRFToken, session.CSRFKey) {
	t.Helper()
	proofHistory, err := (kernel.SignInProofUseMigrationSource{Base: nativeCanonicalFixtureHistory(f.tenant), Version: 54}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, proofHistory[len(proofHistory)-1].UpSQL()); err != nil {
		t.Fatal(err)
	}
	issueHistory, err := (sessionpg.IssueMigrationSource{Base: sessionpg.RevocationMigrationSource{Base: sessionpg.MigrationSource{Schema: f.sessionConfig.Schema, Version: 51}, Version: 55}, Version: 56}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range issueHistory[1:] {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	installSource(t, f.ctx, f.pool, sessionpg.CSRFMigrationSource{Schema: f.sessionConfig.Schema, Version: 57})
	return issueNamedManagedUpdateCookie(t, f, string(f.actor))
}

func issueNamedManagedUpdateCookie(t *testing.T, f *managedConnectionAdminFixture, name string) (organization.Authentication, session.CSRFToken, session.CSRFKey) {
	t.Helper()
	admin, err := (&ManagedConnectionService{config: ManagedConnectionServiceConfig{Sessions: f.sessions}}).authenticateManagedAdmin(f.ctx, f.admin)
	if err != nil {
		t.Fatal(err)
	}
	spec := admin.spec
	spec.SessionID, spec.FamilyID = "cookie-"+name, "cookie-family-"+name
	spec.Lookup = session.TokenDigest{}
	spec.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
	spec.LastActivityAt = spec.IssuedAt
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sessionpg.SessionAuthorityKeys(f.tenant, f.actor, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	vector.SessionFamily, vector.Session = session.AuthorityBinding{ScopeKey: keys.Family, Version: 1}, session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	proofID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.ID = authenticationproof.ProofID(proofID)
	spec.Authentication.Proof.IssuedAt, spec.Authentication.Proof.ExpiresAt = spec.IssuedAt.Add(-time.Second), spec.IssuedAt.Add(time.Minute)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	source := &managedUpdateCookieProofSource{record: authenticationproof.SignedSignInRecord{Issuer: "cookie-test", Environment: "test", State: authenticationproof.SignInStateAuthenticated, Proof: spec.Authentication.Proof, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1, KeyID: "key"}}
	frame, err := source.record.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	source.record.Signature = ed25519.Sign(private, frame)
	authority, err := authenticationproof.NewAuthorityAuthenticator(authenticationproof.AuthorityConfig{Issuer: "cookie-test", Environment: "test", Audience: spec.Audience, Algorithm: "EdDSA", Profile: "shared-issuer-v1", AccessKeys: []authenticationproof.AuthorityKey{{ID: "key", PublicKey: public}}, EvidenceKeys: []authenticationproof.AuthorityKey{{ID: "key", PublicKey: public}}, Source: source, Clock: clock.System{}, ReadTimeout: time.Second, ClockUncertainty: time.Second, MaximumDelegationDepth: 4})
	if err != nil {
		t.Fatal(err)
	}
	proofIssuer, err := authenticationproof.AuthenticatedProofIssuerFromAuthenticator(authority)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := proofIssuer.IssueAuthenticatedProof(f.ctx, spec.Authentication.Proof)
	if err != nil {
		t.Fatal(err)
	}
	coordinator := f.config.Coordinator
	coordinator.FinalAuthentication = &kernel.FinalAuthenticationConfig{Authority: authority, Namespace: "cookie-test"}
	executor, err := sessionpg.NewIssueExecutor(f.pool, sessionpg.IssueExecutorConfig{Repository: f.sessionConfig, Profile: sessionpg.IssueAdmissionConfig(f.sessionProfile), Coordinator: coordinator, Authorization: f.config.Authorization, Clock: clock.System{}, PolicyID: f.config.PolicyID, PolicyVersion: 1, AuditRetentionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(7, []byte("managed-update-cookie-dedicated-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := session.NewSessionIssuerWithCSRF(executor, session.IssuerConfig{Authority: authority, Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: f.sessionKey, TokenSize: 32, Cookie: cookie}, key)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: command, TenantID: f.tenant, UserID: f.actor, ActorID: identity.ActorID(f.actor), ActorKind: authorization.SubjectUser, OperationID: "identity.session.issue", SchemaID: "session-issue", SchemaVersion: 1, PolicyID: f.config.PolicyID, PolicyVersion: 1, CorrelationID: string(command), RecordID: spec.SessionID}
	prepared, err := issuer.Prepare(binding, spec, proof)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue(f.ctx, prepared)
	if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("real cookie issuance", err)
	}
	csrf, err := prepared.CSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := issued.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return organization.Authentication{TenantID: f.tenant, Bearer: authentication.NewBearerCredential(wire)}, csrf, key
}
