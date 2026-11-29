//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionRotateCookieRequiresStoredSynchronizer(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-rotate", "cookie-rotate-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	retained := []session.CSRFKey{key}
	rotator, err := NewManagedConnectionCookieRotator(service, retained)
	if err != nil {
		t.Fatal(err)
	}
	retained[0] = session.CSRFKey{}
	preparation := ConnectionRotatePreparationRequest{Authentication: auth, ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1}
	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	countOriginals := func() (int, int) {
		t.Helper()
		var keys, commands int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.scim.connection-rotate'),(SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-rotate')`).Scan(&keys, &commands); err != nil {
			t.Fatal(err)
		}
		return keys, commands
	}
	for _, candidate := range []session.CSRFToken{{}, wrong} {
		if actor, err := rotator.ConnectionRotateCookieRateActor(f.ctx, auth, candidate); err == nil || actor != "" {
			t.Fatal("invalid synchronizer acquired rotation quota actor", err)
		}
		if command, err := rotator.PrepareConnectionRotateCookie(f.ctx, preparation, candidate); err == nil || command != (identity.Command{}) {
			t.Fatal("invalid synchronizer prepared rotation custody", err)
		}
		if keys, commands := countOriginals(); keys != 0 || commands != 0 {
			t.Fatal("invalid synchronizer reserved canonical rotation or command")
		}
	}
	if actor, err := rotator.ConnectionRotateCookieRateActor(f.ctx, auth, token); err != nil || actor != f.actor {
		t.Fatal("current cookie synchronizer did not resolve rotation actor", err)
	}
	command, err := rotator.PrepareConnectionRotateCookie(f.ctx, preparation, token)
	if err != nil || command == (identity.Command{}) {
		t.Fatal("issued cookie could not prepare original rotation", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("cookie preparation withdrew predecessor", err)
	}
	request := ConnectionRotateRequest{Authentication: auth, ConnectionID: preparation.ConnectionID, ExpectedVersion: 1, Command: command}
	for _, candidate := range []session.CSRFToken{{}, wrong} {
		if out, err := rotator.ConnectionRotateCookie(f.ctx, request, candidate); err == nil || out.Connection.Version() != 0 || out.Bearer.Token() != "" {
			t.Fatal("invalid synchronizer executed prepared cookie rotation", err)
		}
		if keys, commands := countOriginals(); keys != 1 || commands != 0 {
			t.Fatal("invalid synchronizer reserved a native rotation command")
		}
	}
	rotated, err := rotator.ConnectionRotateCookie(f.ctx, request, token)
	if err != nil || rotated.Connection.Version() != 2 || rotated.Connection.Scope() != created.Connection.Scope() || rotated.Bearer.Token() == "" || rotated.TokenID() == "" || rotated.PreviousBearerDisposition != PreviousBearerRevoked {
		t.Fatal("cookie rotation did not commit one zero-overlap successor", err)
	}
	out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer})
	assertManagedReadDenial(t, out, err, 401)
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: rotated.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("new cookie-issued managed bearer could not provision", err)
	}
	for range 2 {
		repeated, err := rotator.PrepareConnectionRotateCookie(f.ctx, preparation, token)
		original, _ := command.Feature()
		again, ok := repeated.Feature()
		if err != nil || !ok || original.Binding != again.Binding || !bytes.Equal(original.Fields[0].Value.Bytes, again.Fields[0].Value.Bytes) {
			t.Fatal("cookie preparation changed original command after commit", err)
		}
		replayed, err := rotator.ConnectionRotateCookie(f.ctx, request, token)
		if err != nil || replayed.Connection.Version() != 2 || replayed.Bearer.Token() != "" || replayed.TokenID() != "" || replayed.PreviousCredentialID != rotated.PreviousCredentialID || replayed.PreviousBearerDisposition != PreviousBearerRevoked {
			t.Fatal("cookie retry revealed or regenerated a successor", err)
		}
	}
	if keys, commands := countOriginals(); keys != 1 || commands != 1 {
		t.Fatal("cookie replay allocated another original or credential command")
	}
	if out, err := rotator.ConnectionRotateCookie(f.ctx, request, wrong); err == nil || out.Connection.Version() != 0 || out.Bearer.Token() != "" {
		t.Fatal("wrong synchronizer disclosed committed rotation metadata", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim_admin_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(f.tenant), "cookie-"+string(f.actor)); err != nil {
		t.Fatal(err)
	}
	if out, err := rotator.ConnectionRotateCookie(f.ctx, request, token); err == nil || out.Connection.Version() != 0 || out.Bearer.Token() != "" {
		t.Fatal("withdrawn cookie session disclosed committed rotation metadata", err)
	}
}

func TestManagedConnectionRotateCookieCannotCrossRecoverCanonicalTransport(t *testing.T) {
	for _, cookieFirst := range []bool{false, true} {
		name := "bearer-first"
		if cookieFirst {
			name = "cookie-first"
		}
		t.Run(name, func(t *testing.T) {
			f := newManagedConnectionAdminFixture(t)
			service, _ := newManagedConnectionWriteFixture(t, f)
			created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-rotate-transport", "cookie-rotate-transport-create"))
			if err != nil {
				t.Fatal(err)
			}
			auth, token, key := issueManagedUpdateCookie(t, f)
			rotator, err := NewManagedConnectionCookieRotator(service, []session.CSRFKey{key})
			if err != nil {
				t.Fatal(err)
			}
			preparation := ConnectionRotatePreparationRequest{Authentication: auth, ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1}
			prepareOriginal := service.PrepareConnectionRotate
			prepareOther := func(ctx context.Context, request ConnectionRotatePreparationRequest) (identity.Command, error) {
				return rotator.PrepareConnectionRotateCookie(ctx, request, token)
			}
			executeOriginal := service.ConnectionRotate
			executeOther := func(ctx context.Context, request ConnectionRotateRequest) (ConnectionRotateResult, error) {
				return rotator.ConnectionRotateCookie(ctx, request, token)
			}
			if cookieFirst {
				prepareOriginal, prepareOther = prepareOther, prepareOriginal
				executeOriginal, executeOther = executeOther, executeOriginal
			}
			command, err := prepareOriginal(f.ctx, preparation)
			if err != nil {
				t.Fatal(err)
			}
			var conflict identity.ConflictError
			if other, err := prepareOther(f.ctx, preparation); !errors.As(err, &conflict) || other != (identity.Command{}) {
				t.Fatal("other transport allocated or recovered original canonical custody", err)
			}
			request := ConnectionRotateRequest{Authentication: auth, ConnectionID: preparation.ConnectionID, ExpectedVersion: 1, Command: command}
			if out, err := executeOther(f.ctx, request); !errors.As(err, &conflict) || out.Connection.Version() != 0 || out.Bearer.Token() != "" {
				t.Fatal("other transport executed original canonical custody", err)
			}
			if out, err := executeOriginal(f.ctx, request); err != nil || out.Connection.Version() != 2 || out.Bearer.Token() == "" {
				t.Fatal("transport denial damaged the valid original rotation", err)
			}
		})
	}
}

func TestManagedConnectionRotateCookieFinalSessionChangeRollsBack(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-rotate-rollback", "cookie-rotate-rollback-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	rotator, err := NewManagedConnectionCookieRotator(service, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	preparation := ConnectionRotatePreparationRequest{Authentication: auth, ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1}
	command, err := rotator.PrepareConnectionRotateCookie(f.ctx, preparation, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_cookie_rotate_session_loss() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN UPDATE scim_admin_sessions.sessions SET state='revoked' WHERE tenant_id=NEW.tenant_id AND record->>'Schema'='2'; RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='cookie rotation session loss reached'; RETURN NEW; END $f$; CREATE TRIGGER fixture_cookie_rotate_session_loss AFTER UPDATE ON scim.connections FOR EACH ROW EXECUTE FUNCTION scim.fixture_cookie_rotate_session_loss()`); err != nil {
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
	failed, err := NewManagedConnectionCookieRotator(failing, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	request := ConnectionRotateRequest{Authentication: auth, ConnectionID: preparation.ConnectionID, ExpectedVersion: 1, Command: command}
	if out, err := failed.ConnectionRotateCookie(f.ctx, request, token); err == nil || out.Connection.Version() != 0 || out.Bearer.Token() != "" || !reached.Load() {
		t.Fatal("late cookie-session loss did not abort protected rotation", err)
	}
	if source, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err != nil || source.config().ConnectionVersion != 1 {
		t.Fatal("failed cookie rotation withdrew predecessor", err)
	}
}

func TestManagedConnectionRotateCookieLostCommitRecoversWithoutBearer(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-rotate-lost", "cookie-rotate-lost-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	rotator, err := NewManagedConnectionCookieRotator(service, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	preparation := ConnectionRotatePreparationRequest{Authentication: auth, ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1}
	command, err := rotator.PrepareConnectionRotateCookie(f.ctx, preparation, token)
	if err != nil {
		t.Fatal(err)
	}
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
	unknown, err := NewManagedConnectionCookieRotator(uncertain, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	request := ConnectionRotateRequest{Authentication: auth, ConnectionID: preparation.ConnectionID, ExpectedVersion: 1, Command: command}
	if out, err := unknown.ConnectionRotateCookie(f.ctx, request, token); err == nil || out.Bearer.Token() != "" || out.Connection.Version() != 0 || !fault.hit.Load() {
		t.Fatal("lost cookie rotation COMMIT leaked bearer or was not reached", err)
	}
	if out, err := rotator.ConnectionRotateCookie(f.ctx, request, token); err != nil || out.Connection.Version() != 2 || out.Bearer.Token() != "" || out.TokenID() != "" || out.PreviousBearerDisposition != PreviousBearerRevoked {
		t.Fatal("uncertain cookie rotation did not recover metadata only", err)
	}
	if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err == nil {
		t.Fatal("committed uncertain cookie rotation retained predecessor")
	}
}
