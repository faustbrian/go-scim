//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeletionStandalonePreparationOutboxFailureRestoresProvisionalErasure(t *testing.T) {
	v, target, request := readyManagedDeletionStandalonePreparationRecovery(t, "rollback")
	originals := snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command)
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `CREATE FUNCTION scim.fixture_standalone_preparation_outbox_failure() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM identity.commands c WHERE c.command_id=NEW.command_id
  AND c.purpose='identity.scim.connection-delete.dispose-standalone-preparation') THEN RETURN NEW; END IF;
 IF NOT EXISTS (SELECT 1 FROM identity.request_key_mappings m
  WHERE m.command_id=decode(translate($q$`+string(target.command)+`$q$,'-_','+/')||'==','base64')
  AND m.request_preparation_ciphertext IS NULL AND m.request_preparation_erased_by=NEW.command_id) THEN
  RAISE EXCEPTION 'fixture did not reach exact provisional standalone erasure marker';
 END IF;
 RAISE NOTICE USING ERRCODE='PZ090',MESSAGE='owned provisional standalone erasure reached required outbox';
 RAISE EXCEPTION 'owned standalone preparation outbox failure';
 END $f$;
 CREATE TRIGGER fixture_standalone_preparation_outbox_failure BEFORE INSERT ON public.identity_outbox_bindings
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_standalone_preparation_outbox_failure()`); err != nil {
		t.Fatal("install exact-original failure at the required native outbox boundary", err)
	}
	reached := new(atomic.Bool)
	failing := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
			if notice.Code == "PZ090" {
				reached.Store(true)
			}
		}
		return nil
	})
	out, err := failing.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "standalone-preparations-outbox-rollback"))
	if err == nil || out != (ConnectionDeletionStandalonePreparationResult{}) || !reached.Load() {
		t.Fatal("required outbox failure did not follow exact provisional erasure or disclosed a receipt", err)
	}
	assertManagedDeletionStandalonePreparation(t, v, target, true)
	var unmarked bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT request_preparation_erased_by IS NULL
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(target.command)).Scan(&unmarked); err != nil || !unmarked {
		t.Fatal("failed required effect retained the provisional operator erasure marker", err)
	}
	var committed, successful, events int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-standalone-preparation' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-standalone-preparation' AND outcome=$1),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id)
  WHERE c.purpose='identity.scim.connection-delete.dispose-standalone-preparation')`, int16(audit.OutcomeSucceeded)).
		Scan(&committed, &successful, &events); err != nil || committed != 0 || successful != 0 || events != 0 {
		t.Fatal("rolled-back erasure retained a committed disposition or successful native audit/outbox effect", err)
	}
	if snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command) != originals {
		t.Fatal("late required-effect failure changed original ciphertext custody, terminal command, directory or native effects")
	}
}

type standalonePreparationDispositionCommitFaultConn struct{ *nativeFaultConn }

func (c *standalonePreparationDispositionCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionStandalonePreparationRecoversLostActualCommitWithCurrentAuthority(t *testing.T) {
	v, target, request := readyManagedDeletionStandalonePreparationRecovery(t, "lost-commit")
	originals := snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command)
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &standalonePreparationDispositionCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "standalone-preparations-lost-commit-original")
	out, err := uncertain.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || out != (ConnectionDeletionStandalonePreparationResult{}) || !fault.hit.Load() {
		t.Fatal("lost actual COMMIT acknowledgement disclosed a receipt or lost exact operator custody", err)
	}
	want := ConnectionDeletionStandalonePreparationResult{
		CommandID: unknown.CommandID, HoldRevision: request.HoldRevision, OriginalCommandID: target.command,
	}
	assertManagedDeletionStandalonePreparation(t, v, target, false)
	var marker bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT request_preparation_erased_by=decode(translate($2,'-_','+/')||'==','base64')
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(target.command), string(unknown.CommandID)).Scan(&marker); err != nil || !marker {
		t.Fatal("unknown acknowledgement did not follow the exact actual durable erasure", err)
	}
	snapshotManagedDeletionStandaloneDisposition(t, v, unknown.CommandID)
	if snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command) != originals {
		t.Fatal("actual uncertain commit changed original terminal command, directory, correlation or native effects")
	}
	v.recordHold(t, request.HoldRevision, ConnectionDeletionHoldHeld, "standalone-preparations-lost-commit-newer-hold")
	v.authorizedHoldRevision = request.HoldRevision
	v.allow = false
	if denied, err := v.service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key); !errors.As(err, new(identity.ForbiddenError)) || denied != (ConnectionDeletionStandalonePreparationResult{}) {
		t.Fatal("same-key recovery disclosed the durable receipt without current retention authority", err)
	}
	v.allow = true
	retained := snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command)
	receipt := snapshotManagedDeletionStandaloneDisposition(t, v, unknown.CommandID)
	for range 2 {
		reconstructed, err := v.base.WithConnectionDeletionStandalonePreparationDisposition(v.policy)
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := reconstructed.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key)
		if err != nil || recovered != want {
			t.Fatal("authorized same-key recovery did not disclose the exact original receipt after a newer hold", err)
		}
		assertManagedDeletionStandalonePreparation(t, v, target, false)
		if snapshotManagedDeletionStandaloneDisposition(t, v, unknown.CommandID) != receipt ||
			snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command) != retained {
			t.Fatal("same-key recovery rewrote the original receipt or duplicated native effects")
		}
	}
}

func readyManagedDeletionStandalonePreparationRecovery(t *testing.T, suffix string) (*managedDeletionVerifierFixture, managedDeletionStandalonePatch, ConnectionDeletionStandalonePreparationRequest) {
	t.Helper()
	v := newManagedDeletionVerifierFixture(t)
	source := kernel.SCIMStandalonePreparationDispositionMigrationSource{
		Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 90, ValidationVersion: 91,
	}
	history, err := source.Load(v.f.ctx)
	if err != nil {
		t.Fatal("load standalone preparation disposition storage history", err)
	}
	for _, step := range history[len(history)-2:] {
		if _, err := v.f.pool.Raw().Exec(v.f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install standalone preparation disposition storage", err)
		}
	}
	created, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-preparations-recovery", "standalone-preparations-recovery-create-"+suffix))
	if err != nil {
		t.Fatal("create live connection before its actual standalone conditional Patch", err)
	}
	target := commitManagedDeletionStandalonePatch(t, v, created, "recovery-"+suffix)
	retireManagedDeletionBulkPreparationScope(t, v, created)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "standalone-preparations-recovery-clear-"+suffix)
	v.policy = configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || decision.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		request := decision.Request
		outcome := authorization.Deny
		if v.allow && request.Action == ConnectionDeletionStandalonePreparationDispositionPermission &&
			request.Tenant == authorization.TenantID(v.f.tenant) && request.Subject.Kind == authorization.SubjectUser &&
			request.Subject.ID == authorization.SubjectID(v.f.actor) && request.Resource.Type == "scim_connection" &&
			request.Resource.ID == authorization.ResourceID(v.scope.Connection.ProviderConnectionID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.cascade-id", string(v.scope.CascadeID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.generation", strconv.FormatUint(v.scope.Generation, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.organization", string(v.scope.Connection.OrganizationID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.provider", string(v.scope.Connection.ProviderID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.aggregate-version", strconv.FormatUint(v.scope.AggregateVersion, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.trigger-event", v.scope.TriggerEventID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(v.authorizedHoldRevision, 10)) {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: decision.PolicyRevision}, nil
	})
	v.service, err = v.base.WithConnectionDeletionStandalonePreparationDisposition(v.policy)
	if err != nil {
		t.Fatal("select current exact-scope standalone preparation retention authority", err)
	}
	return v, target, ConnectionDeletionStandalonePreparationRequest{
		Scope: v.scope, HoldRevision: clear.Revision, OriginalCommandID: target.command,
	}
}
