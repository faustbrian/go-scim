//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionStandalonePreparationCutoverRejectsNewLegacyCustody(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installManagedUnstartedStandalonePreparationHistory(t, v)
	installSource(t, v.f.ctx, v.f.pool, ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97})
	legacyWriter := v.service
	connection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-cutover", "standalone-cutover-target"))
	if err != nil {
		t.Fatal("create the real cutover connection", err)
	}
	siblingConnection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-cutover", "standalone-cutover-sibling"))
	if err != nil {
		t.Fatal("create the independent same-provider sibling", err)
	}
	legacy := commitManagedDeletionStandalonePatch(t, v, connection, "cutover-legacy")
	sibling := commitManagedDeletionStandalonePatch(t, v, siblingConnection, "cutover-sibling")
	v.service, err = v.service.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal("select the upgraded annotated writer without changing the prior service", err)
	}
	annotated := commitManagedDeletionStandalonePatch(t, v, connection, "cutover-annotated")
	freshRequest := managedStandaloneCutoverPatchRequest(t, v, legacyWriter, connection)
	before := snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command)

	installManagedStandalonePreparationCutoverFixture(t, v)

	if snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command) != before {
		t.Fatal("selecting cutover changed historical mappings, commands, results, directory or connection state")
	}
	assertManagedDeletionStandalonePreparation(t, v, legacy, true)
	assertManagedDeletionStandalonePreparation(t, v, annotated, true)
	assertManagedDeletionStandalonePreparation(t, v, sibling, true)
	for _, writer := range []*ManagedConnectionService{legacyWriter, v.service} {
		replayed, err := writer.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, legacy.request, legacy.admit)
		if err != nil || replayed.Status != legacy.response.Status || replayed.ETag != legacy.response.ETag ||
			replayed.Location != legacy.response.Location || !bytes.Equal(replayed.Body, legacy.response.Body) {
			t.Fatal("cutover changed a genuine prior legacy PATCH replay", err)
		}
	}
	before = snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command)
	response, err := legacyWriter.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, freshRequest, legacy.admit)
	assertManagedReadDenial(t, response, err, 503)
	if snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command) != before {
		t.Fatal("the unupgraded writer retained fresh custody or changed local state after cutover")
	}

	response, err = v.service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, freshRequest, legacy.admit)
	if err != nil || response.Status != 200 || response.ETag == freshRequest.IfMatch ||
		parseNativeUser(t, response).UserName != "standalone-cutover-upgraded" {
		t.Fatal("the configured annotated writer could not prepare and commit after cutover", err)
	}
	scope := connection.Connection.Scope()
	var known bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT r.scim_preparation_profile=c.configuration_digest
 AND r.scim_preparation_organization_id=c.organization_id AND r.scim_preparation_provider_id=c.provider_id
 AND r.scim_preparation_connection_id=c.connection_id AND r.request_preparation_ciphertext IS NOT NULL
 FROM scim.users u JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN identity.request_key_mappings r ON r.command_id=decode(translate(u.command_id,'-_','+/')||'==','base64')
 WHERE u.tenant_id=$1 AND u.organization_id=$2 AND u.provider_id=$3 AND u.connection_id=$4 AND u.resource_id=$5`,
		string(v.f.tenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID),
		freshRequest.ResourceID).Scan(&known); err != nil || !known {
		t.Fatal("the successful upgraded PATCH did not retain its exact current native provenance", err)
	}
	// Ordinary provisioning uses its own native route/namespace and remains
	// available to a prior service; cutover applies only to standalone PATCH.
	created, err := legacyWriter.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: siblingConnection.Bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"standalone-cutover-unrelated"}`),
	})
	if err != nil || created.Status != 201 {
		t.Fatal("standalone cutover changed an unrelated native route and request namespace", err)
	}
	retireManagedDeletionBulkPreparationScope(t, v, connection)
	before = snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command)
	for _, original := range []identity.CommandID{legacy.command, annotated.command} {
		assertManagedStandaloneCutoverExactInsertReplay(t, v, original)
	}
	if snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command) != before {
		t.Fatal("exact INSERT conflict replay after retirement introduced custody or changed retained state")
	}
	assertManagedDeletionStandalonePreparation(t, v, legacy, true)
	assertManagedDeletionStandalonePreparation(t, v, annotated, true)
	assertManagedDeletionStandalonePreparation(t, v, sibling, true)
}

func installManagedStandalonePreparationCutoverFixture(t *testing.T, v *managedDeletionVerifierFixture) {
	t.Helper()
	history, err := (ManagedConnectionStandalonePreparationCutoverMigrationSource{Version: 99}).Load(v.f.ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load the selected standalone preparation cutover", err)
	}
	tx, err := v.f.pool.Raw().Begin(v.f.ctx)
	if err != nil {
		t.Fatal("begin cutover installation", err)
	}
	defer tx.Rollback(v.f.ctx)
	if _, err := tx.Exec(v.f.ctx, history[0].UpSQL()); err != nil {
		var failure *pgconn.PgError
		if errors.As(err, &failure) {
			t.Fatalf("cutover installation: SQLSTATE=%s constraint=%s position=%d", failure.Code, failure.ConstraintName, failure.Position)
		}
		t.Fatal("cutover installation failed without a PostgreSQL diagnostic")
	}
	if err := tx.Commit(v.f.ctx); err != nil {
		t.Fatal("commit cutover installation", err)
	}
}

func managedStandaloneCutoverPatchRequest(t *testing.T, v *managedDeletionVerifierFixture,
	writer *ManagedConnectionService, connection ConnectionCreateResult,
) scim.Request {
	t.Helper()
	created, err := writer.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"standalone-cutover-before-upgrade"}`),
	})
	if err != nil || created.Status != 201 {
		t.Fatal("create the real User before the fresh cutover PATCH", err)
	}
	return scim.Request{Operation: scim.UserPatch, Credential: connection.Bearer,
		ResourceID: parseNativeUser(t, created).ID, IfMatch: created.ETag, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"standalone-cutover-upgraded"}]}`),
	}
}

func assertManagedStandaloneCutoverExactInsertReplay(t *testing.T, v *managedDeletionVerifierFixture, original identity.CommandID) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(original))
	if err != nil {
		t.Fatal("decode the original native mapping identity", err)
	}
	candidate, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	candidateRaw, err := base64.RawURLEncoding.DecodeString(string(candidate))
	if err != nil {
		t.Fatal(err)
	}
	// BEFORE INSERT still runs for a raced kernel correlation after another
	// transaction won the exact immutable key. Its existing ON CONFLICT target
	// must keep that original mapping, even after the connection retired.
	tag, err := v.f.pool.Raw().Exec(v.f.ctx, guardFixtureCorrelationInsert, raw, nil, candidateRaw, nil)
	if err != nil || tag.RowsAffected() != 0 {
		t.Fatal("the original kernel conflict target could no longer deduplicate a prior mapping", err)
	}
}
