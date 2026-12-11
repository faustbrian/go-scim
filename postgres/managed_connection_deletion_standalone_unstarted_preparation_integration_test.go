//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgconn"

	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionDeletionStandalonePreparationRetiresUnstartedNativePatchOnlyWhenSelected(t *testing.T) {
	proveManagedConnectionUnstartedRetirement(t, false)
}

func TestManagedConnectionStandalonePreparationGuardPreservesNativeLifecycle(t *testing.T) {
	proveManagedConnectionUnstartedRetirement(t, true)
}

func proveManagedConnectionUnstartedRetirement(t *testing.T, installGuard bool) {
	t.Helper()
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installManagedUnstartedStandalonePreparationHistory(t, v)
	if installGuard {
		source := ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97}
		steps, err := source.Load(v.f.ctx)
		if err != nil || len(steps) != 1 {
			t.Fatal("load the selected managed preparation admission guard", err)
		}
		if _, err := v.f.pool.Raw().Exec(v.f.ctx, steps[0].UpSQL()); err != nil {
			t.Fatal("install the admission guard before selecting native preparation", err)
		}
	}
	if _, err := v.base.WithUnstartedStandalonePatchPreparationRetirement(); err != ErrInvalidConfiguration {
		t.Fatal("unstarted retirement did not require prior provenance selection", err)
	}
	var err error
	v.base, err = v.base.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal("select original-profile custody for disposition", err)
	}
	v.service, err = v.service.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal("select original-profile custody before native preparation", err)
	}
	targetConnection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-unstarted", "standalone-unstarted-target"))
	if err != nil || targetConnection.Bearer.Token() == "" {
		t.Fatal("create the live target through the managed owner", err)
	}
	siblingConnection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-unstarted", "standalone-unstarted-sibling"))
	if err != nil || siblingConnection.Bearer.Token() == "" {
		t.Fatal("create an independent same-provider sibling", err)
	}
	target := retainManagedDeletionUnstartedStandalonePatch(t, v, targetConnection)
	sibling := commitManagedDeletionStandalonePatch(t, v, siblingConnection, "unstarted-sibling")
	assertManagedDeletionUnstartedStandalonePatch(t, v, target, targetConnection)
	if installGuard {
		assertManagedStandalonePreparationGuard(t, v, target.command, sibling.command, true)
	}
	retireManagedDeletionBulkPreparationScope(t, v, targetConnection)
	if installGuard {
		assertManagedStandalonePreparationGuard(t, v, target.command, sibling.command, false)
	}
	v.finishPrerequisites(t)
	clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "standalone-unstarted-clear")
	allowed := 0
	retention := managedHistoricalStandalonePreparationPolicy(v, clearHold)
	policy := configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		out, err := retention.Decide(ctx, decision)
		if err == nil && out.Outcome == authorization.Allow {
			allowed++
		}
		return out, err
	})
	service, err := v.base.WithConnectionDeletionStandalonePreparationDisposition(policy)
	if err != nil {
		t.Fatal("select current independent retention authority", err)
	}
	request := ConnectionDeletionStandalonePreparationRequest{
		Scope: v.scope, HoldRevision: clearHold.Revision, OriginalCommandID: target.command,
	}
	preserved := snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command)
	preparations := snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target.command, sibling.command, clearHold.Revision)
	// Installing the forward schema does not select unstarted retirement. The
	// existing provenance-only reader still requires an original terminal journal.
	out, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "standalone-unstarted-dispose"))
	if !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionStandalonePreparationResult{}) || allowed == 0 {
		t.Fatal("an independently authorized unstarted preparation did not reach the current terminal-journal denial", err)
	}
	assertPreserved := func() {
		t.Helper()
		assertManagedDeletionUnstartedStandalonePatch(t, v, target, targetConnection)
		assertManagedDeletionStandalonePreparation(t, v, sibling, true)
		if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved ||
			snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target.command, sibling.command, clearHold.Revision) != preparations {
			t.Fatal("unstarted disposition changed exact preparation provenance, sibling custody, Users, current hold or pending connection")
		}
		var committed bool
		if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT EXISTS(SELECT 1 FROM identity.commands
 WHERE purpose='identity.scim.connection-delete.dispose-standalone-preparation' AND state='committed')`).Scan(&committed); err != nil || committed {
			t.Fatal("refused unstarted disposition committed an erasure receipt", err)
		}
	}
	assertPreserved()
	enabled, err := service.WithUnstartedStandalonePatchPreparationRetirement()
	if err != nil || service.writer().unstartedStandalonePatchRetirement || v.base.writer().unstartedStandalonePatchRetirement {
		t.Fatal("retirement selection did not remain on its configured copy", err)
	}
	preservedCustody := snapshotManagedDeletionUnstartedStandaloneCustody(t, v, target.command, sibling.command)
	key := managedDeletionAuditRequestKey(t, "standalone-unstarted-retire")
	disposed, err := enabled.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key)
	if err != nil || disposed.CommandID == "" || disposed.CommandID == target.command ||
		disposed.OriginalCommandID != target.command || disposed.HoldRevision != clearHold.Revision {
		t.Fatal("selected native retirement did not erase the exact unstarted preparation", err)
	}
	assertRetired := func() {
		t.Helper()
		assertManagedDeletionStandalonePreparation(t, v, target, false)
		assertManagedDeletionStandalonePreparation(t, v, sibling, true)
		assertManagedDeletionUnstartedStandaloneRetired(t, v, target.command, disposed.CommandID)
		if snapshotManagedDeletionUnstartedStandaloneCustody(t, v, target.command, sibling.command) != preservedCustody ||
			snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target.command, sibling.command, clearHold.Revision) != preparations {
			t.Fatal("unstarted retirement changed original provenance, sibling custody, Users, current hold or pending connection")
		}
	}
	assertRetired()
	receipt := snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID)
	for range 2 {
		reconstructed, err := service.WithUnstartedStandalonePatchPreparationRetirement()
		if err != nil {
			t.Fatal("reconstruct selected retirement service", err)
		}
		if replay, err := reconstructed.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key); err != nil || replay != disposed {
			t.Fatal("same-key retirement did not recover its exact original disposition", err)
		}
		assertRetired()
		if snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID) != receipt {
			t.Fatal("same-key retirement repeated a native effect or rewrote its receipt")
		}
	}
	response, err := enabled.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, target.request, target.admit)
	assertManagedReadDenial(t, response, err, 401)
	replayed, err := enabled.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, sibling.request, sibling.admit)
	if err != nil || replayed.Status != sibling.response.Status || replayed.ETag != sibling.response.ETag ||
		replayed.Location != sibling.response.Location || !bytes.Equal(replayed.Body, sibling.response.Body) {
		t.Fatal("unstarted target disposition changed the live sibling's original native PATCH replay", err)
	}
	assertRetired()
	if snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID) != receipt {
		t.Fatal("retired bearer denial or sibling replay changed the retirement receipt")
	}
}

// Copy the native fixture's immutable storage shape inside a disposable
// transaction. This helper never dispatches the copied PATCH.
const guardFixtureCorrelationInsert = `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext,scim_preparation_organization_id,scim_preparation_provider_id,
 scim_preparation_connection_id,scim_preparation_profile,scim_preparation_policy_version)
 SELECT namespace,tenant_id,actor_id,actor_kind,method,route_id,COALESCE($2::bytea,key_digest),
 COALESCE($3::bytea,command_id),fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,
 request_preparation_ciphertext,scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,
 COALESCE($4::bytea,scim_preparation_profile),scim_preparation_policy_version
 FROM identity.request_key_mappings WHERE command_id=$1
 ON CONFLICT(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest) DO NOTHING`

// Verify the database boundary separately from the service's early admission.
// All writes and test-role grants are rolled back.
func assertManagedStandalonePreparationGuard(t *testing.T, v *managedDeletionVerifierFixture, original, sibling identity.CommandID, active bool) {
	t.Helper()
	const guard = "scim_managed_standalone_preparation_connection_guard"
	type check struct {
		name, code, constraint string
		lockPrivilege, replay  bool
		assertHeldLock         bool
		profile                []byte
		rows                   int64
	}
	checks := []check{
		{name: "retired cannot retain new custody", lockPrivilege: true, code: "23514", constraint: guard},
		{name: "retired exact key still deduplicates", lockPrivilege: true, replay: true},
	}
	if active {
		stale := sha256.Sum256([]byte("fixture stale SCIM preparation profile"))
		checks = []check{
			{name: "active writer retains current profile under an exact lock", lockPrivilege: true, assertHeldLock: true, rows: 1},
			{name: "active writer cannot retain stale profile", lockPrivilege: true, profile: stale[:], code: "23514", constraint: guard},
			{name: "no row-lock privilege does not borrow migration authority", code: "42501"},
		}
	}
	command, err := base64.RawURLEncoding.DecodeString(string(original))
	if err != nil {
		t.Fatal("encode original native preparation key", err)
	}
	siblingCommand, err := base64.RawURLEncoding.DecodeString(string(sibling))
	if err != nil {
		t.Fatal("encode sibling native preparation key", err)
	}
	for _, item := range checks {
		t.Run(item.name, func(t *testing.T) {
			tx, err := v.f.pool.Raw().Begin(v.f.ctx)
			if err != nil {
				t.Fatal("begin isolated guard check", err)
			}
			defer func() { _ = tx.Rollback(v.f.ctx) }()
			if _, err := tx.Exec(v.f.ctx, `CREATE ROLE scim_guard_fixture_writer NOLOGIN;
 GRANT USAGE ON SCHEMA identity,scim TO scim_guard_fixture_writer;
 GRANT SELECT,INSERT ON identity.request_key_mappings TO scim_guard_fixture_writer;
 GRANT SELECT ON scim.connections,scim.managed_connections TO scim_guard_fixture_writer;`); err != nil {
				t.Fatal("prepare fixture-owned limited writer", err)
			}
			if item.lockPrivilege {
				if _, err := tx.Exec(v.f.ctx, `GRANT UPDATE(configuration_digest) ON scim.connections TO scim_guard_fixture_writer`); err != nil {
					t.Fatal("grant row-lock privilege on the isolated fixture", err)
				}
			}
			if _, err := tx.Exec(v.f.ctx, `SET LOCAL ROLE scim_guard_fixture_writer`); err != nil {
				t.Fatal("select fixture-owned writer", err)
			}
			var key, candidate []byte
			if !item.replay {
				digest := sha256.Sum256([]byte(item.name))
				key, candidate = digest[:], digest[:16]
			}
			tag, err := tx.Exec(v.f.ctx, guardFixtureCorrelationInsert, command, key, candidate, item.profile)
			if item.code == "" {
				if err != nil || tag.RowsAffected() != item.rows {
					t.Fatal("managed preparation guard did not preserve the permitted write or replay", tag.RowsAffected(), err)
				}
				if item.assertHeldLock {
					assertManagedStandalonePreparationConnectionLock(t, v, command, siblingCommand)
				}
				return
			}
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != item.code || failure.ConstraintName != item.constraint {
				t.Fatal("expected the exact database enforcement boundary", err)
			}
		})
	}
}

// Test lock compatibility while the admitted preparation is still in its
// transaction. No connection is mutated by these independent lock requests.
func assertManagedStandalonePreparationConnectionLock(t *testing.T, v *managedDeletionVerifierFixture, target, sibling []byte) {
	t.Helper()
	const lock = `SELECT c.connection_id FROM scim.connections c
 JOIN identity.request_key_mappings r ON c.tenant_id=r.tenant_id
  AND c.organization_id=r.scim_preparation_organization_id AND c.provider_id=r.scim_preparation_provider_id
  AND c.connection_id=r.scim_preparation_connection_id WHERE r.command_id=$1 FOR NO KEY UPDATE OF c NOWAIT`
	for _, candidate := range []struct {
		command []byte
		blocked bool
	}{{sibling, false}, {target, true}} {
		tx, err := v.f.pool.Raw().Begin(v.f.ctx)
		if err != nil {
			t.Fatal("open independent connection-lock witness", err)
		}
		var connectionID string
		err = tx.QueryRow(v.f.ctx, lock, candidate.command).Scan(&connectionID)
		rollbackErr := tx.Rollback(v.f.ctx)
		if rollbackErr != nil {
			t.Fatal("release isolated connection-lock witness", rollbackErr)
		}
		if !candidate.blocked {
			if err != nil || connectionID == "" {
				t.Fatal("preparation unnecessarily locked a sibling connection", err)
			}
			continue
		}
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "55P03" {
			t.Fatal("admitted preparation did not retain the target connection lock", err)
		}
	}
}

func TestManagedConnectionDeletionStandalonePreparationRetirementRefusesLegacyAndNativeAbortedOrigins(t *testing.T) {
	for _, scenario := range []string{"unknown-legacy-provenance", "native-aborted-command"} {
		t.Run(scenario, func(t *testing.T) {
			v := newManagedDeletionVerifierFixture(t)
			installManagedStandalonePreparationProvenanceHistory(t, v)
			installManagedUnstartedStandalonePreparationHistory(t, v)
			var err error
			v.base, err = v.base.WithStandalonePatchPreparationProvenance()
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "native-aborted-command" {
				v.service, err = v.service.WithStandalonePatchPreparationProvenance()
				if err != nil {
					t.Fatal(err)
				}
			}
			connection, err := v.service.ConnectionCreate(v.f.ctx,
				managedConnectionCreateRequest(t, v.f, "standalone-unstarted-refusal", "standalone-unstarted-refusal-create"))
			if err != nil {
				t.Fatal("create native connection before the unresolved original", err)
			}
			target := retainManagedDeletionUnstartedStandalonePatch(t, v, connection)
			if scenario == "native-aborted-command" {
				competing := target.request
				competing.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"standalone-competing-winner"}]}`)
				if result, err := v.service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, competing, target.admit); err != nil || result.Status != 200 {
					t.Fatal("commit a real competing conditional PATCH", err)
				}
				result, err := v.service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, target.request, target.admit)
				assertManagedReadDenial(t, result, err, 412)
			}
			var legacy bool
			var claims, journals int
			err = v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT m.scim_preparation_profile IS NULL,
 (SELECT count(*) FROM identity.identity_command_id_claims i WHERE i.command_id=m.command_id),
 (SELECT count(*) FROM identity.commands c WHERE c.command_id=m.command_id AND c.state='aborted')
 FROM identity.request_key_mappings m WHERE m.command_id=decode(translate($1,'-_','+/')||'==','base64')`,
				string(target.command)).Scan(&legacy, &claims, &journals)
			if err != nil || scenario == "unknown-legacy-provenance" && (!legacy || claims != 0 || journals != 0) ||
				scenario == "native-aborted-command" && (legacy || claims != 1 || journals != 1) {
				t.Fatal("fixture did not retain the actual legacy or claimed native aborted origin", err)
			}
			retireManagedDeletionBulkPreparationScope(t, v, connection)
			v.finishPrerequisites(t)
			clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "standalone-unstarted-refusal-clear")
			service, err := v.base.WithConnectionDeletionStandalonePreparationDisposition(managedHistoricalStandalonePreparationPolicy(v, clearHold))
			if err == nil {
				service, err = service.WithUnstartedStandalonePatchPreparationRetirement()
			}
			if err != nil {
				t.Fatal("select current independent retirement authority", err)
			}
			preserved := snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command)
			preparations := snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target.command, target.command, clearHold.Revision)
			out, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin,
				ConnectionDeletionStandalonePreparationRequest{Scope: v.scope, HoldRevision: clearHold.Revision, OriginalCommandID: target.command},
				managedDeletionAuditRequestKey(t, "standalone-unstarted-refusal-dispose"))
			if !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionStandalonePreparationResult{}) {
				t.Fatal("retirement accepted unknown legacy provenance or a genuinely claimed aborted original", err)
			}
			assertManagedDeletionStandalonePreparation(t, v, target, true)
			if snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command) != preserved ||
				snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target.command, target.command, clearHold.Revision) != preparations {
				t.Fatal("refused retirement changed original custody or the pending connection and current hold")
			}
		})
	}
}

// Store.Prepare is the real native bridge, including its published coordinator
// and sealed provenance. Only Commit stops at this test-owned application
// boundary, before the native command can acquire a permanent claim or journal.
type managedUnstartedStandalonePatchStore struct {
	*protocolBridge
	command identity.CommandID
	commits int
}

func (s *managedUnstartedStandalonePatchStore) Commit(_ context.Context, prepared scim.PreparedWrite, _ scim.Change) (scim.WriteResult, error) {
	s.command = prepared.Intent.CommandID
	s.commits++
	return scim.WriteResult{Outcome: scim.WriteOutcomeNotCommitted, Failure: scim.NewError(503, "")}, nil
}

func retainManagedDeletionUnstartedStandalonePatch(t *testing.T, v *managedDeletionVerifierFixture, connection ConnectionCreateResult) managedDeletionStandalonePatch {
	t.Helper()
	created, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"standalone-unstarted-original"}`),
	})
	if err != nil || created.Status != 201 {
		t.Fatal("create the real User before unstarted conditional PATCH", err)
	}
	request := scim.Request{Operation: scim.UserPatch, Credential: connection.Bearer,
		ResourceID: parseNativeUser(t, created).ID, IfMatch: created.ETag, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"standalone-unstarted-patched"}]}`),
	}
	source, err := v.service.loadManagedProvisioning(v.f.ctx, v.f.tenant, connection.Bearer)
	if err != nil {
		t.Fatal("load the real managed native service", err)
	}
	bridge := &protocolBridge{service: source}
	store := &managedUnstartedStandalonePatchStore{protocolBridge: bridge}
	c := source.config()
	protocol, err := scim.NewUsersService(scim.Config{Store: store, Authenticator: bridge, Authorizer: bridge, Mapper: bridge,
		Limits: c.Limits, BaseURL: c.BaseURL, RequestTimeout: c.MaximumDuration})
	if err != nil {
		t.Fatal("compose the native protocol with a preparation-to-command boundary", err)
	}
	admissions := 0
	admit := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		admissions++
		if ctx.Err() != nil || client.ID != c.ActorID || client.TenantID != c.Scope.TenantID {
			t.Error("unstarted PATCH admission lost its real configured principal")
			return scim.NewError(503, "")
		}
		return nil
	}
	response, err := source.executeProtocol(v.f.ctx, request, func(ctx context.Context, request scim.Request) (scim.Response, error) {
		return protocol.ExecuteAdmittedPatch(ctx, request, func(ctx context.Context) *scim.Error {
			return admit(ctx, scim.ProtocolClient{ID: c.ActorID, TenantID: c.Scope.TenantID})
		})
	})
	assertManagedReadDenial(t, response, err, 503)
	if admissions != 1 || store.commits != 1 || store.command == "" {
		t.Fatal("the real admitted PATCH did not successfully prepare before the command boundary")
	}
	selected := managedDeletionStandalonePatch{command: store.command, request: request, admit: admit}
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT request_preparation_identity,request_preparation_ciphertext
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(selected.command)).Scan(&selected.identity, &selected.ciphertext); err != nil || len(selected.identity) != 32 || len(selected.ciphertext) == 0 {
		t.Fatal("native preparation did not retain its live authenticated ciphertext", err)
	}
	t.Cleanup(func() {
		clear(selected.identity)
		clear(selected.ciphertext)
	})
	unchanged, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant,
		scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: request.ResourceID})
	if err != nil || unchanged.Status != 200 || unchanged.ETag != created.ETag ||
		parseNativeUser(t, unchanged).UserName != "standalone-unstarted-original" {
		t.Fatal("preparation-only PATCH changed its native User", err)
	}
	return selected
}

func assertManagedDeletionUnstartedStandalonePatch(t *testing.T, v *managedDeletionVerifierFixture, selected managedDeletionStandalonePatch, connection ConnectionCreateResult) {
	t.Helper()
	assertManagedDeletionStandalonePreparation(t, v, selected, true)
	scope := connection.Connection.Scope()
	var exact bool
	var claims, journals, audits, events int
	err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 m.tenant_id=$2 AND m.actor_id=$3 AND m.actor_kind='service-account' AND m.method='PATCH' AND m.route_id=$4
 AND m.scim_preparation_organization_id=$5 AND m.scim_preparation_provider_id=$6 AND m.scim_preparation_connection_id=$7
 AND m.scim_preparation_profile=c.configuration_digest AND m.scim_preparation_policy_version=$8::text::numeric
 AND m.request_preparation_erased_by IS NULL,
 (SELECT count(*) FROM identity.identity_command_id_claims i WHERE i.command_id=m.command_id),
 (SELECT count(*) FROM identity.commands j WHERE j.command_id=m.command_id),
 (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=m.command_id),
 (SELECT count(*) FROM public.identity_outbox_bindings o WHERE o.command_id=m.command_id)
 FROM identity.request_key_mappings m JOIN scim.connections c ON c.tenant_id=m.tenant_id
 AND c.connection_id=m.scim_preparation_connection_id
 WHERE m.command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(selected.command), string(scope.TenantID),
		string(v.f.config.ActorID), string(scim.UserPatch), string(scope.OrganizationID), string(scope.ProviderID),
		string(scope.ProviderConnectionID), strconv.FormatUint(v.service.writer().config.Provisioning.PolicyVersion, 10)).
		Scan(&exact, &claims, &journals, &audits, &events)
	if err != nil || !exact || claims != 0 || journals != 0 || audits != 0 || events != 0 {
		t.Fatal("exact native standalone preparation lost its scope, original profile/policy or unclaimed, unjournaled status", err)
	}
}

func snapshotManagedDeletionUnstartedStandaloneRetention(t *testing.T, v *managedDeletionVerifierFixture, target, sibling identity.CommandID, revision uint64) string {
	t.Helper()
	var pending bool
	var state string
	err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT c.state='deletion-pending' AND d.state='pending'
 AND h.state='clear' AND h.revision=$3,
 jsonb_build_object('connection',to_jsonb(c),'cascade',to_jsonb(d),'hold',to_jsonb(h),
 'preparations',(SELECT jsonb_agg(CASE WHEN m.command_id=decode(translate($1,'-_','+/')||'==','base64')
  THEN to_jsonb(m)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'] ELSE to_jsonb(m) END ORDER BY m.command_id)
  FROM identity.request_key_mappings m
  WHERE m.command_id IN(decode(translate($1,'-_','+/')||'==','base64'),decode(translate($2,'-_','+/')||'==','base64'))),
 'sibling_claim',(SELECT to_jsonb(i) FROM identity.identity_command_id_claims i
  WHERE i.command_id=decode(translate($2,'-_','+/')||'==','base64')))::text
 FROM scim.connections c JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.connection_delete_hold_decisions h USING(cascade_id,generation)
 WHERE d.cascade_id=$4 AND d.generation=$5::numeric
 AND h.revision=(SELECT max(latest.revision) FROM scim.connection_delete_hold_decisions latest
  WHERE latest.cascade_id=d.cascade_id AND latest.generation=d.generation)`,
		string(target), string(sibling), int64(revision), string(v.scope.CascadeID), strconv.FormatUint(v.scope.Generation, 10)).Scan(&pending, &state)
	if err != nil || !pending {
		t.Fatal("unstarted preparation fixture lost its actual pending deletion and current clear hold", err)
	}
	return state
}

func snapshotManagedDeletionUnstartedStandaloneCustody(t *testing.T, v *managedDeletionVerifierFixture, target, sibling identity.CommandID) string {
	t.Helper()
	var state map[string]json.RawMessage
	if err := json.Unmarshal([]byte(snapshotManagedDeletionStandaloneCustody(t, v, target, sibling)), &state); err != nil {
		t.Fatal("decode native original custody snapshot", err)
	}
	// Retirement adds only the original's dedicated permanent refusal. Its exact
	// claim is asserted separately; the sibling's full claim remains snapshotted.
	delete(state, "claims")
	wire, err := json.Marshal(state)
	if err != nil {
		t.Fatal("snapshot custody outside the separately asserted original claim", err)
	}
	return string(wire)
}

func assertManagedDeletionUnstartedStandaloneRetired(t *testing.T, v *managedDeletionVerifierFixture, original, disposition identity.CommandID) {
	t.Helper()
	var retired bool
	var journals, audits, events int
	err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT i.retired
 AND i.scim_preparation_retired_by=decode(translate($2,'-_','+/')||'==','base64')
 AND m.request_preparation_erased_by=i.scim_preparation_retired_by AND m.request_preparation_ciphertext IS NULL,
 (SELECT count(*) FROM identity.commands c WHERE c.command_id=i.command_id),
 (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=i.command_id),
 (SELECT count(*) FROM public.identity_outbox_bindings o WHERE o.command_id=i.command_id)
 FROM identity.identity_command_id_claims i JOIN identity.request_key_mappings m USING(command_id)
 WHERE i.command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(original), string(disposition)).
		Scan(&retired, &journals, &audits, &events)
	if err != nil || !retired || journals != 0 || audits != 0 || events != 0 {
		t.Fatal("unstarted retirement lost its exact permanent refusal or fabricated original command history", err)
	}
}

func installManagedUnstartedStandalonePreparationHistory(t *testing.T, v *managedDeletionVerifierFixture) {
	t.Helper()
	history, err := (kernel.SCIMStandaloneUnstartedPreparationMigrationSource{
		Base: kernel.SCIMStandalonePreparationProvenanceMigrationSource{
			Base: kernel.SCIMStandalonePreparationDispositionMigrationSource{
				Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 90, ValidationVersion: 91,
			},
			Version: 92, ValidationVersion: 93, IndexVersion: 94,
		},
		Version: 95, ValidationVersion: 96,
	}).Load(v.f.ctx)
	if err != nil {
		t.Fatal("load the forward unstarted retirement history", err)
	}
	for _, migration := range history[len(history)-2:] {
		if _, err := v.f.pool.Raw().Exec(v.f.ctx, migration.UpSQL()); err != nil {
			t.Fatal("install unstarted retirement after the existing provenance history", err)
		}
	}
}
