//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestManagedConnectionDeletionStandalonePreparationDisposesOriginalProfileAfterNativeRotation(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	var err error
	v.base, err = v.base.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal("select immutable original-profile custody before native preparation", err)
	}
	v.service, err = v.service.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal(err)
	}
	targetConnection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-historical-profile", "standalone-historical-target"))
	if err != nil || targetConnection.Bearer.Token() == "" {
		t.Fatal("create the live target through the native managed owner", err)
	}
	siblingConnection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-historical-profile", "standalone-historical-sibling"))
	if err != nil || siblingConnection.Bearer.Token() == "" {
		t.Fatal("create an independent same-provider sibling", err)
	}
	target := commitManagedDeletionStandalonePatch(t, v, targetConnection, "historical-target")
	sibling := commitManagedDeletionStandalonePatch(t, v, siblingConnection, "historical-sibling")
	readTargetProfile := func() []byte {
		t.Helper()
		scope := targetConnection.Connection.Scope()
		var profile []byte
		if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT configuration_digest FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
			string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID)).Scan(&profile); err != nil || len(profile) != 32 {
			t.Fatal("read the real target's exact native configuration digest", err)
		}
		return profile
	}
	originalProfile := readTargetProfile()
	defer clear(originalProfile)
	var originalNamespace string
	var retainedProfile []byte
	var exactScope bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT m.namespace,m.scim_preparation_profile,
 m.scim_preparation_organization_id=c.organization_id AND m.scim_preparation_provider_id=c.provider_id
 AND m.scim_preparation_connection_id=c.connection_id AND m.scim_preparation_policy_version=$2::text::numeric
 FROM identity.request_key_mappings m JOIN scim.connections c ON c.tenant_id=m.tenant_id
 AND c.connection_id=m.scim_preparation_connection_id
 WHERE m.command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(target.command), strconv.FormatUint(v.service.writer().config.Provisioning.PolicyVersion, 10)).
		Scan(&originalNamespace, &retainedProfile, &exactScope); err != nil || !exactScope || !bytes.Equal(retainedProfile, originalProfile) {
		t.Fatal("native standalone PATCH did not atomically retain its exact original managed scope and encryption profile", err)
	}
	defer clear(retainedProfile)
	rotationRequest := prepareManagedRotation(t, v.f, v.service, targetConnection.Connection)
	rotationFeature, ok := rotationRequest.Command.Feature()
	if !ok || rotationFeature.Binding.CommandID == "" {
		t.Fatal("native rotation preparation did not retain its actual command identity")
	}
	rotated, err := v.service.ConnectionRotate(v.f.ctx, rotationRequest)
	if err != nil || rotated.Connection.Scope() != targetConnection.Connection.Scope() ||
		rotated.Connection.Version() != targetConnection.Connection.Version()+1 || rotated.Bearer.Token() == "" {
		t.Fatal("native rotation did not commit the exact connection successor", err)
	}
	rotatedProfile := readTargetProfile()
	defer clear(rotatedProfile)
	if bytes.Equal(originalProfile, rotatedProfile) {
		t.Fatal("native rotation did not change the preparation's historical configuration profile")
	}
	live, err := v.service.loadManagedProvisioning(v.f.ctx, v.f.tenant, rotated.Bearer)
	if err != nil || live.config().RequestKeys.Namespace+managedPatchNamespaceSuffix != originalNamespace ||
		!bytes.Equal(live.profile[:], rotatedProfile) {
		t.Fatal("rotation must retain the exact standalone namespace while advancing the live preparation profile", err)
	}
	assertManagedDeletionStandalonePreparation(t, v, target, true)
	assertManagedDeletionStandalonePreparation(t, v, sibling, true)
	retireManagedDeletionBulkPreparationScope(t, v, ConnectionCreateResult{Connection: rotated.Connection, Bearer: rotated.Bearer})
	v.finishPrerequisites(t)
	clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "standalone-historical-clear")
	policy := managedHistoricalStandalonePreparationPolicy(v, clearHold)
	service, err := v.base.WithConnectionDeletionStandalonePreparationDisposition(policy)
	if err != nil {
		t.Fatal("select current independent exact-scope retention authority", err)
	}
	request := ConnectionDeletionStandalonePreparationRequest{
		Scope: v.scope, HoldRevision: clearHold.Revision, OriginalCommandID: target.command,
	}
	preserved := snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command)
	rotationPreserved := snapshotManagedDeletionStandaloneCustody(t, v, target.command, rotationFeature.Binding.CommandID)
	siblingRequest := request
	siblingRequest.OriginalCommandID = sibling.command
	if out, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, siblingRequest,
		managedDeletionAuditRequestKey(t, "standalone-historical-sibling-refused")); err == nil || out != (ConnectionDeletionStandalonePreparationResult{}) {
		t.Fatal("the target's deletion scope permitted disposition of a known sibling profile", err)
	}
	assertManagedDeletionStandalonePreparation(t, v, target, true)
	assertManagedDeletionStandalonePreparation(t, v, sibling, true)
	if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved ||
		snapshotManagedDeletionStandaloneCustody(t, v, target.command, rotationFeature.Binding.CommandID) != rotationPreserved {
		t.Fatal("refused sibling disposition changed target, rotation or sibling custody")
	}
	key := managedDeletionAuditRequestKey(t, "standalone-historical-dispose")
	disposed, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key)
	if err != nil || disposed.CommandID == "" || disposed.CommandID == target.command ||
		disposed.OriginalCommandID != target.command || disposed.HoldRevision != clearHold.Revision {
		t.Fatal("authorized original standalone PATCH preparation could not be disposed after native rotation changed its profile", err)
	}
	assertManagedDeletionStandalonePreparation(t, v, target, false)
	assertManagedDeletionStandalonePreparation(t, v, sibling, true)
	if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved ||
		snapshotManagedDeletionStandaloneCustody(t, v, target.command, rotationFeature.Binding.CommandID) != rotationPreserved {
		t.Fatal("historical preparation disposition changed original receipts, rotation output, sibling custody or local directory state")
	}
	var marker bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT request_preparation_erased_by=decode(translate($2,'-_','+/')||'==','base64')
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(target.command), string(disposed.CommandID)).Scan(&marker); err != nil || !marker {
		t.Fatal("historical preparation lost its exact native disposition command marker", err)
	}
	receipt := snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID)
	reconstructed, err := v.base.WithConnectionDeletionStandalonePreparationDisposition(policy)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := reconstructed.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key); err != nil || replay != disposed {
		t.Fatal("same-key retry did not retain the historical-profile disposition's original receipt", err)
	}
	if snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID) != receipt ||
		snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved ||
		snapshotManagedDeletionStandaloneCustody(t, v, target.command, rotationFeature.Binding.CommandID) != rotationPreserved {
		t.Fatal("historical-profile receipt replay changed preserved custody or repeated native output")
	}
	response, err := service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, target.request, target.admit)
	assertManagedReadDenial(t, response, err, 401)
	replayedSibling, err := service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, sibling.request, sibling.admit)
	if err != nil || replayedSibling.Status != sibling.response.Status || replayedSibling.ETag != sibling.response.ETag ||
		replayedSibling.Location != sibling.response.Location || !bytes.Equal(replayedSibling.Body, sibling.response.Body) {
		t.Fatal("historical-profile disposition changed the live sibling's native headerless PATCH result", err)
	}
	if snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID) != receipt ||
		snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved ||
		snapshotManagedDeletionStandaloneCustody(t, v, target.command, rotationFeature.Binding.CommandID) != rotationPreserved {
		t.Fatal("retired bearer denial or sibling replay changed original commands, local state or other output")
	}
}

func TestManagedConnectionDeletionStandalonePreparationLegacyProfileFallback(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		rotate bool
	}{
		{name: "unchanged-current-profile"},
		{name: "rotated-profile-remains-unresolved", rotate: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			v := newManagedDeletionVerifierFixture(t)
			created, err := v.service.ConnectionCreate(v.f.ctx,
				managedConnectionCreateRequest(t, v.f, "standalone-legacy-profile", "standalone-legacy-target"))
			if err != nil || created.Bearer.Token() == "" {
				t.Fatal("create native connection without provenance selection", err)
			}
			target := commitManagedDeletionStandalonePatch(t, v, created, "legacy-profile")
			installManagedStandalonePreparationProvenanceHistory(t, v)
			if scenario.rotate {
				rotated, err := v.service.ConnectionRotate(v.f.ctx, prepareManagedRotation(t, v.f, v.service, created.Connection))
				if err != nil || rotated.Bearer.Token() == "" {
					t.Fatal("rotate the genuine legacy preparation's connection", err)
				}
				created = ConnectionCreateResult{Connection: rotated.Connection, Bearer: rotated.Bearer}
			}
			retireManagedDeletionBulkPreparationScope(t, v, created)
			v.finishPrerequisites(t)
			clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "standalone-legacy-clear")
			selected, err := v.base.WithStandalonePatchPreparationProvenance()
			if err != nil {
				t.Fatal(err)
			}
			service, err := selected.WithConnectionDeletionStandalonePreparationDisposition(managedHistoricalStandalonePreparationPolicy(v, clearHold))
			if err != nil {
				t.Fatal(err)
			}
			request := ConnectionDeletionStandalonePreparationRequest{
				Scope: v.scope, HoldRevision: clearHold.Revision, OriginalCommandID: target.command,
			}
			preserved := snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command)
			result, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request,
				managedDeletionAuditRequestKey(t, "standalone-legacy-dispose"))
			if scenario.rotate {
				if !errors.As(err, new(identity.UnavailableError)) || result != (ConnectionDeletionStandalonePreparationResult{}) {
					t.Fatal("unknown legacy provenance guessed a historical profile or erased unauthenticated material", err)
				}
			} else if err != nil || result.CommandID == "" || result.OriginalCommandID != target.command || result.HoldRevision != clearHold.Revision {
				t.Fatal("known current legacy profile did not preserve existing exact disposition", err)
			}
			assertManagedDeletionStandalonePreparation(t, v, target, scenario.rotate)
			if snapshotManagedDeletionStandaloneCustody(t, v, target.command, target.command) != preserved {
				t.Fatal("legacy profile handling changed original command custody or local directory state")
			}
			var unknown bool
			if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT scim_preparation_profile IS NULL
 AND scim_preparation_organization_id IS NULL AND scim_preparation_provider_id IS NULL
 AND scim_preparation_connection_id IS NULL AND scim_preparation_policy_version IS NULL
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`,
				string(target.command)).Scan(&unknown); err != nil || !unknown {
				t.Fatal("forward installation or disposition retroactively enrolled unknown legacy provenance", err)
			}
			if scenario.rotate {
				var committed bool
				if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT EXISTS(SELECT 1 FROM identity.commands
 WHERE purpose='identity.scim.connection-delete.dispose-standalone-preparation' AND state='committed')`).Scan(&committed); err != nil || committed {
					t.Fatal("unresolved rotated legacy preparation committed an erasure receipt", err)
				}
			}
		})
	}
}

func installManagedStandalonePreparationProvenanceHistory(t *testing.T, v *managedDeletionVerifierFixture) {
	t.Helper()
	history, err := (kernel.SCIMStandalonePreparationProvenanceMigrationSource{
		Base: kernel.SCIMStandalonePreparationDispositionMigrationSource{
			Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 90, ValidationVersion: 91,
		},
		Version: 92, ValidationVersion: 93, IndexVersion: 94,
	}).Load(v.f.ctx)
	if err != nil {
		t.Fatal("load the composed standalone disposition and provenance histories", err)
	}
	for _, step := range history[len(history)-5:] {
		if _, err := v.f.pool.Raw().Exec(v.f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install standalone disposition and provenance storage", err)
		}
	}
}

func managedHistoricalStandalonePreparationPolicy(v *managedDeletionVerifierFixture, clearHold ConnectionDeletionHoldResult) authorization.Service {
	return configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || decision.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		request := decision.Request
		outcome := authorization.Deny
		if request.Action == ConnectionDeletionStandalonePreparationDispositionPermission &&
			request.Tenant == authorization.TenantID(v.f.tenant) && request.Subject.Kind == authorization.SubjectUser &&
			request.Subject.ID == authorization.SubjectID(v.f.actor) && request.Resource.Type == "scim_connection" &&
			request.Resource.ID == authorization.ResourceID(v.scope.Connection.ProviderConnectionID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.cascade-id", string(v.scope.CascadeID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.generation", strconv.FormatUint(v.scope.Generation, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.organization", string(v.scope.Connection.OrganizationID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.provider", string(v.scope.Connection.ProviderID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.aggregate-version", strconv.FormatUint(v.scope.AggregateVersion, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.trigger-event", v.scope.TriggerEventID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(clearHold.Revision, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.material", "standalone-patch-preparation") {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: decision.PolicyRevision}, nil
	})
}
