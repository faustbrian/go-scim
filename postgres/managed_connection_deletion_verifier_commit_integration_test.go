//go:build integration

package scimpostgres

import (
	"errors"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeletionVerifierFinalAuthorityLossRestoresVerifier(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "verifier-final-authority-clear")
	before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	digests := snapshotManagedDeletionVerifierDigests(t, v.f)
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `CREATE FUNCTION scim.fixture_verifier_authority_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 UPDATE organization.memberships m SET role='member',version=m.version+1,authorization_version=m.authorization_version+1
 FROM scim.connection_delete_cascades d WHERE d.cascade_id=NEW.cascade_id AND d.generation=NEW.generation
 AND m.tenant_id=d.tenant_id AND m.organization_id=d.organization_id AND m.user_id=$q$`+string(v.f.actor)+`$q$;
 IF NOT FOUND THEN RAISE EXCEPTION 'fixture did not find the original administrator'; END IF;
 RAISE NOTICE USING ERRCODE='PZ004',MESSAGE='owned provisional verifier removal reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_verifier_authority_loss AFTER INSERT ON scim.connection_delete_verifier_dispositions
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_verifier_authority_loss()`); err != nil {
		t.Fatal("install same-Work authority loss after the provisional removal", err)
	}
	reached := new(atomic.Bool)
	selected := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
			if notice.Code == "PZ004" {
				reached.Store(true)
			}
		}
		return nil
	})
	request := ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	out, err := selected.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, "verifier-final-authority-loss"))
	if !reached.Load() || !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionVerifierDispositionResult{}) {
		t.Fatal("provisional verifier removal committed after final authority loss", err)
	}
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, true)
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, ConnectionDeletionVerifierDispositionResult{}, 0)
	if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
		t.Fatal("rollback changed original retained data, membership or verifier digests")
	}
}
