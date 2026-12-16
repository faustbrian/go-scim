//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// Reuse the exact admin Start registration and real coordinator Work. As in
// directorySourceStartWorkOwner, the table effect proves native fencing, not
// production SSO permission or generation insertion.
type directoryStartInventoryWorkOwner struct {
	directorySourceStartWorkOwner
	start DirectoryUserInventoryStart
}

func (p *directoryStartInventoryWorkOwner) requireInventory(ctx context.Context, w kernel.Work, command identity.Command) error {
	return p.groups.RequireDirectorySyncStartInventory(ctx, w, p, command, p.start)
}

func (p *directoryStartInventoryWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	p.applyErr = p.requireInventory(ctx, w, command)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 0, AfterVersion: 1}, nil
}

func (p *directoryStartInventoryWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	if p.mode == "projection drift at final" {
		changed, err := w.Exec(ctx, `UPDATE scim.users SET generation=generation+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, scopeArgs(p.start.source.epoch.Scope)...)
		if err != nil {
			return err
		}
		if changed != 1 {
			return identity.UnavailableError{}
		}
	}
	p.finalErr = p.requireInventory(ctx, w, command)
	return p.finalErr
}

func directoryStartInventoryCommand(t *testing.T, f *managedConnectionAdminFixture, managed *ManagedConnectionService, p *directoryStartInventoryWorkOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	admin, err := managed.authenticateManagedAdmin(f.ctx, f.admin)
	if err != nil || admin.user != f.actor || admin.tenant != f.tenant {
		t.Fatal("authenticate the real human Start administrator", err)
	}
	bindings, err := p.observation.Bindings()
	if err != nil || bindings.ActorID == identity.ActorID(admin.user) {
		t.Fatal("retain the separate configured SCIM source actor", err)
	}
	field, err := p.observation.Field()
	if err != nil {
		t.Fatal(err)
	}
	epoch := p.start.source.epoch
	if p.mode == "wrong epoch commitment" {
		epoch.Revision++
	}
	epochField, err := DirectorySourcePassEpochField(epoch)
	if err != nil {
		t.Fatal(err)
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	fields := []identity.FeatureField{field,
		text("directory.source-id", bindings.Scope.ConnectionID),
		text("directory.provider-id", bindings.Scope.ProviderID),
		text("directory.organization-id", string(bindings.Scope.OrganizationID)),
	}
	if p.mode != "missing epoch commitment" {
		fields = append(fields, epochField)
	}
	coordinator, registry := directorySourceWorkCoordinator(t, f.nativeFixture, p)
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID, TenantID: admin.tenant, UserID: admin.user,
		ActorID: identity.ActorID(admin.user), ActorKind: authorization.SubjectUser,
		OperationID: operation.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: 1,
		SchemaID: operation.SchemaID, SchemaVersion: 1, CorrelationID: "directory-start-inventory-test", RecordID: string(commandID)}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "directory_sync"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(admin.user)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, operation, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(),
		Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: operation}, SubjectType: subject,
		Lifecycle: &kernel.LifecyclePlan{EventType: "sso.directory_sync.started.v1", BeforeVersion: 0, AfterVersion: 1},
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func TestDirectorySyncStartInventoryNativeWorkRetainsSelectedEpoch(t *testing.T) {
	for _, mode := range []string{"current epoch", "projection drift before lock", "projection drift at final", "missing epoch commitment", "wrong epoch commitment"} {
		t.Run(mode, func(t *testing.T) {
			f, managed := managedGroupCreateFixture(t)
			installManagedDeletionAdmissionFixture(t, f.nativeFixture)
			installDirectorySourceEpoch(t, f.nativeFixture)
			created, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "start-inventory-provider", "start-inventory-connection"))
			if err != nil {
				t.Fatal(err)
			}
			source, err := managed.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer)
			if err != nil {
				t.Fatal(err)
			}
			response, err := source.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: created.Bearer,
				ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"StartInventoryOriginal","active":true}`)})
			if err != nil || response.Status != 201 {
				t.Fatal("create the actual selected source User before preparation", response.Status, err)
			}
			groups, err := NewGroupsService(source, 0)
			if err != nil {
				t.Fatal(err)
			}
			original, err := groups.ObserveDirectorySource(f.ctx, source.config().Scope)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := groups.PrepareDirectoryUserInventoryStart(f.ctx, original)
			if err != nil {
				t.Fatal("capture original initial User custody before Start reservation", err)
			}
			wire, err := groups.SealDirectoryUserInventoryStart(f.ctx, selected)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { clear(wire) })
			retained, err := groups.openDirectoryUserInventoryStart(f.ctx, wire)
			if err != nil || retained != selected {
				t.Fatal("retention replaced the exact initial selection", err)
			}
			retainedOriginal, err := retained.restore(source)
			if err != nil {
				t.Fatal(err)
			}
			owner := &directoryStartInventoryWorkOwner{directorySourceStartWorkOwner: directorySourceStartWorkOwner{
				groups: groups, observation: retainedOriginal, mode: mode}, start: retained}
			coordinator, plan := directoryStartInventoryCommand(t, f, managed, owner)
			wantEpoch := selected.source.epoch.Revision
			if mode == "projection drift before lock" {
				changed, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET generation=generation+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, scopeArgs(selected.source.epoch.Scope)...)
				if err != nil || changed.RowsAffected() != 1 {
					t.Fatal("commit a projection change after selected Start preparation", err)
				}
				wantEpoch++
			}
			projectionBefore := directoryEpochProjectionState(t, f.nativeFixture)
			var epochBefore string
			if err := f.pool.Raw().QueryRow(f.ctx, directorySourcePassEpochReadSQL, scopeArgs(selected.source.epoch.Scope)...).Scan(&epochBefore); err != nil || epochBefore != strconv.FormatUint(wantEpoch, 10) {
				t.Fatal("projection drift did not advance the exact selected native epoch", err)
			}
			result, err := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			wantEffects, wantFinal, wantClass := 0, 0, "denied"
			wantAudit := audit.OutcomeDenied
			if mode == "current epoch" {
				wantEffects, wantFinal, wantClass, wantAudit = 1, 1, "", audit.OutcomeSucceeded
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || owner.applyErr != nil || owner.finalErr != nil {
					t.Fatal("exact retained epoch rejected under live native Start Work", result.Outcome, err)
				}
			} else {
				if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("Start accepted drifted or unbound selected inventory", result.Outcome, err)
				}
				if mode == "projection drift at final" {
					wantFinal = 1
					if owner.applyErr != nil || !errors.As(owner.finalErr, new(identity.ForbiddenError)) {
						t.Fatal("final Start fence did not reject the changed original projection")
					}
				} else if !errors.As(owner.applyErr, new(identity.ForbiddenError)) {
					t.Fatal("Apply did not reject changed or unbound original inventory")
				}
			}
			spec, _ := owner.command.Feature()
			replay, replayErr := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			if replayErr != nil || replay.Validate() != nil || replay.Binding != spec.Binding || replay.Outcome != result.Outcome ||
				replay.Feature == nil || result.Feature == nil || *replay.Feature != *result.Feature || owner.applyCalls != 1 || owner.finalCalls != wantFinal || owner.start != selected {
				t.Fatal("exact Start retry replaced original custody, result or native callbacks", replay.Outcome, replayErr)
			}
			var effects, committed, terminal, audits, events int
			err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM public.directory_source_test_effects),
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND state='committed'),
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND (state='committed' AND $2='' OR state='aborted' AND terminal_class=$2)),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=decode(translate($1,'-_','+/')||'==','base64') AND r.outcome=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64'))`,
				string(spec.Binding.CommandID), wantClass, int16(wantAudit)).Scan(&effects, &committed, &terminal, &audits, &events)
			if err != nil || effects != wantEffects || committed != wantEffects || terminal != 1 || audits != 1 || events != wantEffects {
				t.Fatal("Start inventory fence lost atomic effect, original journal, audit or lifecycle", effects, committed, terminal, audits, events, err)
			}
			var epochAfter string
			if err := f.pool.Raw().QueryRow(f.ctx, directorySourcePassEpochReadSQL, scopeArgs(selected.source.epoch.Scope)...).Scan(&epochAfter); err != nil || epochAfter != epochBefore || directoryEpochProjectionState(t, f.nativeFixture) != projectionBefore {
				t.Fatal("Start or final-fence rollback changed the retained projection or epoch", err)
			}
		})
	}
}
