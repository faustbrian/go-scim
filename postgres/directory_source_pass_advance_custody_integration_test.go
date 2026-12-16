//go:build integration

package scimpostgres

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Reuse the exact registered Advance test owner and real envelope provider.
// The optional harmless effect is not an implementation of SSO page progress.
type advanceCustodyWorkOwner struct {
	sourcePassAdvanceFenceOwner
	custody DirectorySourcePassAdvanceCustody
	keys    *finishCustodyKeyBoundary
}

func (p *advanceCustodyWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.keys.inWork.Store(true)
	defer p.keys.inWork.Store(false)
	p.applyCalls++
	if err := p.groups.RequireDirectorySourcePassAdvanceCustody(ctx, w, p, command, p.custody); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.mode != "zero effect" {
		spec, _ := command.Feature()
		if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 1, AfterVersion: 2}, nil
}

func (p *advanceCustodyWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.keys.inWork.Store(true)
	defer p.keys.inWork.Store(false)
	p.finalCalls++
	if p.mode == "late native epoch change" {
		if _, err := w.Exec(ctx, `UPDATE scim.groups SET generation=generation+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(scopeArgs(p.epoch.Scope), p.groupID)...); err != nil {
			return err
		}
	}
	return p.groups.RequireDirectorySourcePassAdvanceCustodyAtCommit(ctx, w, p, command, p.custody)
}

func advanceCustodyWorkCommand(t *testing.T, f *nativeFixture, p *advanceCustodyWorkOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	coordinator, registry := directorySourceWorkCoordinator(t, f, p)
	fields, err := p.custody.Fields()
	if err != nil {
		t.Fatal("derive original Advance command fields before reservation", err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID, TenantID: f.config.Scope.TenantID, ActorID: f.config.ActorID,
		ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: f.config.PolicyVersion,
		SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, CorrelationID: "advance-custody-test", RecordID: "source-pass-generation"}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "directory_sync_generation"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, operation, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(),
		Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: operation}, SubjectType: subject,
		Lifecycle: &kernel.LifecyclePlan{EventType: "directory_sync.source_pass_advanced.v1", BeforeVersion: 1, AfterVersion: 2},
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func TestDirectorySourcePassAdvanceCustodyRestartsNativeWorkWithoutProviderIO(t *testing.T) {
	for _, kind := range []DirectorySourcePassCursorKind{DirectorySourcePassUserCursor, DirectorySourcePassGroupCursor, DirectorySourcePassUserTerminal} {
		for _, mode := range []string{"zero effect", "exact original", "changed native epoch", "late native epoch change"} {
			t.Run(advanceCustodyKindName(kind)+"/"+mode, func(t *testing.T) {
				x := newDirectorySourcePassPhaseBridgeFixture(t, true)
				f := x.fixture
				var cursor DirectoryUserInventoryPageCursor
				switch kind {
				case DirectorySourcePassUserCursor:
					page, err := x.groups.ReadDirectoryUserInventoryPage(f.ctx, x.original, x.budget)
					if err != nil || page.Complete {
						t.Fatal("select actual nonterminal User page", err)
					}
					cursor = page.Next
				case DirectorySourcePassGroupCursor:
					page, err := x.groups.ReadDirectoryGroupInventoryPage(f.ctx, x.original, x.budget)
					if err != nil || page.Complete {
						t.Fatal("select actual nonterminal Group page", err)
					}
					cursor = page.Next.source
				case DirectorySourcePassUserTerminal:
					cursor = x.terminal.Terminal.source
				}
				retained, err := x.groups.sealDirectorySourcePassCursor(f.ctx, kind, cursor)
				if err != nil {
					t.Fatal("retain actual selected native custody", err)
				}
				defer clear(retained)
				native, err := NewService(f.pool, f.config, f.keys)
				if err != nil {
					t.Fatal(err)
				}
				keys := &finishCustodyKeyBoundary{provider: f.keys}
				native.crypto, err = envelope.NewService(keys)
				if err != nil {
					t.Fatal(err)
				}
				groups, err := NewGroupsService(native, scim.DefaultGroupMembers)
				if err != nil {
					t.Fatal(err)
				}
				custody, err := groups.PrepareDirectorySourcePassAdvanceCustody(f.ctx, kind, retained)
				if err != nil || keys.decrypts.Load() == 0 {
					t.Fatal("authenticate original native custody before borrowed Work", err)
				}
				fields, err := custody.Fields()
				want := advanceCustodyOriginalFields(t, x.groups, kind, cursor)
				if err != nil || !reflect.DeepEqual(fields, want) {
					t.Fatal("native restart changed original authority or epoch commitments", err)
				}
				p := &advanceCustodyWorkOwner{sourcePassAdvanceFenceOwner: sourcePassAdvanceFenceOwner{directorySourcePassEpochOwner: directorySourcePassEpochOwner{
					groups: groups, epoch: cursor.epoch, mode: mode, groupID: x.groupIDs[0]}}, custody: custody, keys: keys}
				coordinator, plan := advanceCustodyWorkCommand(t, f, p)
				decryptsBefore := keys.decrypts.Load()
				if mode == "changed native epoch" {
					createDirectoryObservedUser(t, f, "AdvanceCustodyLaterNativeUser")
				}
				before := directoryEpochProjectionState(t, f)
				result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
				wantEffects, wantFinalCalls := 0, 0
				if mode == "zero effect" || mode == "exact original" {
					wantFinalCalls = 1
					if mode == "exact original" {
						wantEffects = 1
					}
					if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != p.FeatureOperations()[0] {
						t.Fatal("exact prepared original failed native Advance Work", err)
					}
					replay, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
					if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || *replay.Feature != *result.Feature {
						t.Fatal("Advance replay changed original receipt", err)
					}
				} else {
					if mode == "late native epoch change" {
						wantFinalCalls = 1
					}
					if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
						t.Fatal("changed native epoch committed prepared Advance Work")
					}
				}
				var effects int
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.directory_source_test_effects`).Scan(&effects); err != nil {
					t.Fatal(err)
				}
				if effects != wantEffects || p.applyCalls != 1 || p.finalCalls != wantFinalCalls || directoryEpochProjectionState(t, f) != before {
					t.Fatal("prepared Advance repeated effects, changed source state or lost terminal rollback")
				}
				if keys.workCalls.Load() != 0 || keys.decrypts.Load() != decryptsBefore {
					t.Fatal("prepared native Advance performed envelope-provider IO in Work")
				}
			})
		}
	}
}

func advanceCustodyKindName(kind DirectorySourcePassCursorKind) string {
	switch kind {
	case DirectorySourcePassUserCursor:
		return "users"
	case DirectorySourcePassGroupCursor:
		return "groups"
	case DirectorySourcePassUserTerminal:
		return "terminal"
	default:
		return "unknown"
	}
}
