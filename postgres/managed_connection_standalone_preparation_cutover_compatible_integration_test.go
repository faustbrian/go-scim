//go:build integration

package scimpostgres

import (
	"bytes"
	"errors"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionStandalonePreparationCutoverCompatibleNativeGuardShapes(t *testing.T) {
	for _, shape := range []string{"original", "password-change-5202", "signup-5203"} {
		t.Run(shape, func(t *testing.T) {
			v := newManagedDeletionVerifierFixture(t)
			installManagedStandalonePreparationProvenanceHistory(t, v)
			installManagedUnstartedStandalonePreparationHistory(t, v)
			installSource(t, v.f.ctx, v.f.pool, ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97})
			installManagedCompatibleCutoverNativeSuccessor(t, v, shape)

			compatible := ManagedConnectionStandalonePreparationCutoverCompatibleMigrationSource{Version: 5204}
			assertManagedCompatibleCutoverPrerequisiteRejects(t, v, compatible,
				"ALTER TABLE identity.request_key_mappings DISABLE TRIGGER request_key_mapping_preparation_guard")
			assertManagedCompatibleCutoverPrerequisiteRejects(t, v, compatible,
				"DROP TRIGGER request_key_mapping_preparation_guard ON identity.request_key_mappings")
			assertManagedCompatibleCutoverPrerequisiteRejects(t, v, compatible, `
DROP TRIGGER request_key_mapping_preparation_guard ON identity.request_key_mappings;
CREATE TRIGGER request_key_mapping_preparation_guard BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (OLD.route_id<>'identity.unrelated') EXECUTE FUNCTION identity.scim_standalone_preparation_guard()`)
			if shape != "original" {
				// The published source deliberately remains incompatible; selecting
				// the new source must not silently change a deployed migration.
				assertManagedCompatibleCutoverPrerequisiteRejects(t, v,
					ManagedConnectionStandalonePreparationCutoverMigrationSource{Version: 5204}, "")
				for _, trigger := range []string{"request_key_mapping_preparation_insert_guard", "request_key_mapping_password_change_guard"} {
					assertManagedCompatibleCutoverPrerequisiteRejects(t, v, compatible,
						"ALTER TABLE identity.request_key_mappings DISABLE TRIGGER "+trigger)
				}
				assertManagedCompatibleCutoverPrerequisiteRejects(t, v, compatible,
					"DROP TRIGGER request_key_mapping_preparation_insert_guard ON identity.request_key_mappings")
				assertManagedCompatibleCutoverPrerequisiteRejects(t, v, compatible,
					"ALTER FUNCTION identity.guard_password_change_input_disposition() SECURITY DEFINER")
			}
			if shape == "signup-5203" {
				assertManagedCompatibleCutoverPrerequisiteRejects(t, v, compatible,
					"ALTER TABLE identity.request_key_mappings DISABLE TRIGGER request_key_mapping_signup_guard")
			}

			legacyWriter := v.service
			connection, err := v.service.ConnectionCreate(v.f.ctx,
				managedConnectionCreateRequest(t, v.f, "compatible-cutover", "compatible-cutover-target"))
			if err != nil {
				t.Fatal("create the real compatible-cutover connection", err)
			}
			legacy := commitManagedDeletionStandalonePatch(t, v, connection, "compatible-cutover-legacy")
			fresh := managedStandaloneCutoverPatchRequest(t, v, legacyWriter, connection)
			v.service, err = v.service.WithStandalonePatchPreparationProvenance()
			if err != nil {
				t.Fatal("select the annotated writer", err)
			}
			annotated := commitManagedDeletionStandalonePatch(t, v, connection, "compatible-cutover-annotated")
			before := snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command)
			history, err := compatible.Load(v.f.ctx)
			if err != nil || len(history) != 1 {
				t.Fatal("load the compatible cutover", err)
			}
			installManagedCompatibleCutoverStep(t, v, history[0])
			if snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command) != before {
				t.Fatal("compatible installation changed retained custody or connection state")
			}
			replayed, err := legacyWriter.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, legacy.request, legacy.admit)
			if err != nil || replayed.Status != legacy.response.Status || replayed.ETag != legacy.response.ETag ||
				replayed.Location != legacy.response.Location || !bytes.Equal(replayed.Body, legacy.response.Body) {
				t.Fatal("compatible cutover changed a genuine prior legacy PATCH replay", err)
			}
			response, err := legacyWriter.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, fresh, legacy.admit)
			assertManagedReadDenial(t, response, err, 503)
			if snapshotManagedDeletionStandaloneCustody(t, v, legacy.command, annotated.command) != before {
				t.Fatal("compatible cutover allowed new unannotated custody or changed retained state")
			}
			response, err = v.service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, fresh, legacy.admit)
			if err != nil || response.Status != 200 || response.ETag == fresh.IfMatch {
				t.Fatal("compatible cutover rejected the upgraded annotated writer", err)
			}
		})
	}
}

func installManagedCompatibleCutoverNativeSuccessor(t *testing.T, v *managedDeletionVerifierFixture, shape string) {
	t.Helper()
	if shape == "original" {
		return
	}
	shared := kernel.SCIMStandalonePreparationDispositionMigrationSource{
		Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 90, ValidationVersion: 91,
	}
	password := kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 5202}
	history, err := password.Load(v.f.ctx)
	if err != nil || len(history) == 0 {
		t.Fatal("load the authenticated native password-change input successor", err)
	}
	installManagedCompatibleCutoverStep(t, v, history[len(history)-1])
	if shape == "signup-5203" {
		history, err := (kernel.UserAnonymizeSignupInputMigrationSource{Base: password, Version: 5203}).Load(v.f.ctx)
		if err != nil || len(history) == 0 {
			t.Fatal("load the authenticated native signup input successor", err)
		}
		installManagedCompatibleCutoverStep(t, v, history[len(history)-1])
	}
}

func installManagedCompatibleCutoverStep(t *testing.T, v *managedDeletionVerifierFixture, step migrations.Migration) {
	t.Helper()
	tx, err := v.f.pool.Raw().Begin(v.f.ctx)
	if err != nil {
		t.Fatal("begin native cutover history installation", err)
	}
	defer tx.Rollback(v.f.ctx)
	if _, err := tx.Exec(v.f.ctx, step.UpSQL()); err != nil {
		t.Fatal("install the selected native cutover history", err)
	}
	if err := tx.Commit(v.f.ctx); err != nil {
		t.Fatal("commit the selected native cutover history", err)
	}
}

func assertManagedCompatibleCutoverPrerequisiteRejects(t *testing.T, v *managedDeletionVerifierFixture,
	source migrations.Source, mutation string,
) {
	t.Helper()
	history, err := source.Load(v.f.ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load one selected cutover declaration", err)
	}
	tx, err := v.f.pool.Raw().Begin(v.f.ctx)
	if err != nil {
		t.Fatal("begin rollback-isolated prerequisite case", err)
	}
	defer tx.Rollback(v.f.ctx)
	if mutation != "" {
		if _, err := tx.Exec(v.f.ctx, mutation); err != nil {
			t.Fatal("apply the rollback-isolated guard mutation", err)
		}
	}
	_, err = tx.Exec(v.f.ctx, history[0].UpSQL())
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "23514" || failure.ConstraintName != "scim_managed_standalone_preparation_cutover_prerequisite" {
		t.Fatal("unknown, incomplete or disabled native guards did not fail the cutover prerequisite", mutation, err)
	}
}
