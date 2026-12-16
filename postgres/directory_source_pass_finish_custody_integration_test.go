//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Delegate to the actual fixture keyring outside Work. If an implementation
// tries provider IO during either native Work callback, reject it before the
// real provider is reached and retain that boundary violation for assertion.
type finishCustodyKeyBoundary struct {
	provider  envelope.KeyProvider
	inWork    atomic.Bool
	decrypts  atomic.Int32
	workCalls atomic.Int32
}

func (k *finishCustodyKeyBoundary) GenerateDataKey(ctx context.Context, reference string, aad envelope.Context) (envelope.DataKey, error) {
	if k.inWork.Load() {
		k.workCalls.Add(1)
		return envelope.DataKey{}, identity.UnavailableError{}
	}
	return k.provider.GenerateDataKey(ctx, reference, aad)
}

func (k *finishCustodyKeyBoundary) DecryptDataKey(ctx context.Context, reference string, wire []byte, aad envelope.Context) ([]byte, error) {
	if k.inWork.Load() {
		k.workCalls.Add(1)
		return nil, identity.UnavailableError{}
	}
	k.decrypts.Add(1)
	return k.provider.DecryptDataKey(ctx, reference, wire, aad)
}

// The harmless effect exercises the published record-scoped kernel callbacks
// and SCIM fences. It is not a fake implementation of native SSO completion.
type finishCustodyWorkOwner struct {
	directorySourcePassEpochOwner
	custody DirectorySourcePassFinishCustody
	keys    *finishCustodyKeyBoundary
}

func (p *finishCustodyWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.keys.inWork.Store(true)
	defer p.keys.inWork.Store(false)
	p.applyCalls++
	if err := p.groups.RequireDirectorySourcePassFinishCustody(ctx, w, p, command, p.custody); err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 1, AfterVersion: 2}, nil
}

func (p *finishCustodyWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.keys.inWork.Store(true)
	defer p.keys.inWork.Store(false)
	p.finalCalls++
	if p.mode == "late native epoch change" {
		if _, err := w.Exec(ctx, `UPDATE scim.groups SET generation=generation+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(scopeArgs(p.epoch.Scope), p.groupID)...); err != nil {
			return err
		}
	}
	return p.groups.RequireDirectorySourcePassFinishCustodyAtCommit(ctx, w, p, command, p.custody)
}

func finishCustodyWorkCommand(t *testing.T, f *nativeFixture, p *finishCustodyWorkOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	coordinator, registry := directorySourceWorkCoordinator(t, f, p)
	fields, err := p.custody.Fields()
	if err != nil {
		t.Fatal("derive both original command commitments from authenticated finish custody", err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID, TenantID: f.config.Scope.TenantID, ActorID: f.config.ActorID,
		ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: f.config.PolicyVersion,
		SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, CorrelationID: "finish-custody-test", RecordID: "source-pass-generation"}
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
		Lifecycle: &kernel.LifecyclePlan{EventType: "directory_sync.source_pass_finished.v1", BeforeVersion: 1, AfterVersion: 2},
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func TestDirectorySourcePassFinishCustodyRestartsNativeWorkWithoutProviderIO(t *testing.T) {
	for _, mode := range []string{"exact original", "empty exact original", "changed native epoch", "late native epoch change", "expired original"} {
		t.Run(mode, func(t *testing.T) {
			x := newDirectorySourcePassPhaseBridgeFixture(t, mode != "empty exact original")
			f := x.fixture
			retained, err := x.groups.SealDirectoryUserInventoryTerminal(f.ctx, x.terminal.Terminal)
			if err != nil || len(retained) == 0 {
				t.Fatal("seal genuine final native User page", err)
			}
			defer clear(retained)
			native, err := NewService(f.pool, f.config, f.keys)
			if err != nil {
				t.Fatal("reconstruct the identical native source after restart", err)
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
			custody, err := groups.PrepareDirectorySourcePassFinishCustody(f.ctx, retained)
			if err != nil || keys.decrypts.Load() == 0 {
				t.Fatal("prepare did not authenticate the retained original outside Work", err)
			}
			fields, err := custody.Fields()
			if err != nil || len(fields) != 2 {
				t.Fatal("prepared custody omitted original source or epoch commitment", err)
			}
			sourceField, err := x.original.Field()
			if err != nil {
				t.Fatal(err)
			}
			epochField, err := DirectorySourcePassEpochField(x.terminal.Epoch)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string][]byte{sourceField.Name: sourceField.Value.Bytes, epochField.Name: epochField.Value.Bytes}
			for _, field := range fields {
				if field.Value.Kind != identity.FeatureBytes || !reflect.DeepEqual(field.Value.Bytes, want[field.Name]) {
					t.Fatal("finish custody renewed or changed an original commitment")
				}
				delete(want, field.Name)
			}
			if len(want) != 0 {
				t.Fatal("finish custody duplicated or omitted a required commitment")
			}
			fields[0].Value.Bytes[0] ^= 1
			again, err := custody.Fields()
			if err != nil || reflect.DeepEqual(fields, again) {
				t.Fatal("editing returned fields changed retained finish custody", err)
			}
			p := &finishCustodyWorkOwner{directorySourcePassEpochOwner: directorySourcePassEpochOwner{groups: groups, mode: mode,
				epoch: x.terminal.Epoch, groupID: x.groupIDs[0]}, custody: custody, keys: keys}
			coordinator, plan := finishCustodyWorkCommand(t, f, p)
			decryptsBefore := keys.decrypts.Load()
			if mode == "changed native epoch" {
				createDirectoryObservedUser(t, f, "FinishCustodyLaterNativeUser")
			}
			if mode == "expired original" {
				timer := time.NewTimer(time.Until(x.admission.ValidUntil) + 10*time.Millisecond)
				defer timer.Stop()
				select {
				case <-f.ctx.Done():
					t.Fatal(f.ctx.Err())
				case <-timer.C:
				}
				if fields, err := custody.Fields(); err == nil || fields != nil {
					t.Fatal("expired finish custody supplied renewed command commitments")
				}
				if expired, err := groups.PrepareDirectorySourcePassFinishCustody(f.ctx, retained); err == nil || !reflect.DeepEqual(expired, DirectorySourcePassFinishCustody{}) {
					t.Fatal("expired retained terminal prepared renewed finish custody")
				}
				// The expired-prepare rejection may authenticate before checking
				// its retained deadline; it still occurs outside Work.
				decryptsBefore = keys.decrypts.Load()
			}
			before := directoryEpochProjectionState(t, f)
			var eventsBefore int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.outbox_messages`).Scan(&eventsBefore); err != nil {
				t.Fatal(err)
			}
			result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
			wantEffects := 0
			if mode == "exact original" || mode == "empty exact original" {
				wantEffects = 1
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 || result.Binding.UserID != "" || result.Binding.AnonymousFlowID != "" {
					t.Fatal("prepared authentic custody failed exact native record-scoped Work", err)
				}
				replay, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || *replay.Feature != *result.Feature || p.applyCalls != 1 || p.finalCalls != 1 {
					t.Fatal("finish custody replay changed the original native receipt or repeated Work", err)
				}
			} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("changed or expired original committed native Work")
			}
			var effects, events int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM public.directory_source_test_effects),(SELECT count(*) FROM public.outbox_messages)`).Scan(&effects, &events); err != nil {
				t.Fatal(err)
			}
			if effects != wantEffects || events-eventsBefore != wantEffects || directoryEpochProjectionState(t, f) != before {
				t.Fatal("finish custody lost atomic effect/outbox/projection rollback")
			}
			if keys.workCalls.Load() != 0 || keys.decrypts.Load() != decryptsBefore {
				t.Fatal("finish Work performed provider IO instead of consuming prepared custody")
			}
		})
	}
}

func TestDirectorySourcePassFinishCustodyRejectsDifferentClosedProfile(t *testing.T) {
	x := newDirectorySourcePassPhaseBridgeFixture(t, false)
	f := x.fixture
	retained, err := x.groups.SealDirectoryUserInventoryTerminal(f.ctx, x.terminal.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(retained)
	changed := f.config
	changed.ConfigurationID += "-next"
	native, err := NewService(f.pool, changed, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := groups.PrepareDirectorySourcePassFinishCustody(f.ctx, retained)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || !reflect.DeepEqual(prepared, DirectorySourcePassFinishCustody{}) {
		t.Fatal("retained terminal crossed the native configuration profile")
	}
}
