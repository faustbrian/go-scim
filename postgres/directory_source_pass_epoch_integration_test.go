//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// Only the harmless test effect stands in for SSO's own generation completion.
// Source locking and epoch advancement use the actual native owners.
type directorySourcePassEpochOwner struct {
	groups      *GroupsService
	observation DirectorySourceObservation
	epoch       DirectorySourceEpoch
	command     identity.Command
	mode        string
	groupID     string
	applyCalls  int
	finalCalls  int
	applyErr    error
}

func (p *directorySourcePassEpochOwner) Descriptor() kernel.ContributorDescriptor {
	if p.mode == "membership child" {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-team-membership", Version: 1}
	}
	return kernel.SSODirectorySyncSourcePassFinishRegistration().Contributor
}

func (p *directorySourcePassEpochOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SSODirectorySyncSourcePassFinishRegistration().Operation}
}

func (p *directorySourcePassEpochOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	spec, ok := command.Feature()
	registration := kernel.SSODirectorySyncSourcePassFinishRegistration()
	transition := kernel.LifecyclePlan{EventType: "directory_sync.source_pass_finished.v1", BeforeVersion: 1, AfterVersion: 2}
	if command != p.command || !ok || spec.Operation != registration.Operation || spec.Binding.RecordID != "source-pass-generation" ||
		spec.Binding.UserID != "" || spec.Binding.AnonymousFlowID != "" || plan.Feature == nil || *plan.Feature != registration ||
		plan.SubjectType != "directory_sync_generation" || plan.Lifecycle == nil || *plan.Lifecycle != transition {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directorySourcePassEpochOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	if p.mode == "reconstructed command" {
		spec, _ := command.Feature()
		var err error
		command, err = identity.NewFeatureCommand(spec)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	var owner kernel.FeatureExecutionContributor = p
	if p.mode == "foreign owner" {
		other := *p
		owner = &other
	}
	p.applyErr = p.groups.RequireDirectorySourcePassEpoch(ctx, w, owner, command, p.observation, p.epoch)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	if p.mode == "exact epoch" {
		// A separate transaction must not obtain the native writer's parent
		// row while finish Work is between its Apply and commit fences.
		tx, err := p.groups.native.pool.Raw().Begin(ctx)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var found int
		err = tx.QueryRow(ctx, `SELECT 1 FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 FOR UPDATE NOWAIT`, scopeArgs(p.epoch.Scope)...).Scan(&found)
		var locked *pgconn.PgError
		if !errors.As(err, &locked) || locked.Code != "55P03" {
			return identity.FeatureReceipt{}, identity.ConflictError{}
		}
	}
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.mode == "original abort" {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 1, AfterVersion: 2}, nil
}

func TestDirectorySourcePassEpochRejectsUninstalledExpansion(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	p := &directorySourcePassEpochOwner{groups: groups, observation: observation,
		epoch: DirectorySourceEpoch{Scope: f.config.Scope, ConnectionVersion: f.config.ConnectionVersion, Revision: 1}}
	coordinator, plan := directorySourcePassEpochCommand(t, f, p)
	result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	var unavailable identity.UnavailableError
	if err == nil || result.Outcome == identity.CommitOutcomeCommitted || !errors.As(p.applyErr, &unavailable) {
		t.Fatal("missing optional epoch schema did not fail as unavailable", err)
	}
	var effects int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.directory_source_test_effects`).Scan(&effects); err != nil || effects != 0 {
		t.Fatal("uninstalled epoch fence wrote a completion effect", err)
	}
}

func (p *directorySourcePassEpochOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	if p.mode == "late native projection change" {
		if _, err := w.Exec(ctx, `UPDATE scim.groups SET generation=generation+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(scopeArgs(p.epoch.Scope), p.groupID)...); err != nil {
			return err
		}
	}
	if p.mode == "late source revocation" {
		if _, err := w.Exec(ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, scopeArgs(p.epoch.Scope)...); err != nil {
			return err
		}
	}
	if p.mode == "reconstructed commit command" {
		spec, _ := command.Feature()
		var err error
		command, err = identity.NewFeatureCommand(spec)
		if err != nil {
			return err
		}
	}
	return p.groups.RequireDirectorySourcePassEpochAtCommit(ctx, w, p, command, p.observation, p.epoch)
}

func (*directorySourcePassEpochOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func directorySourcePassEpochCommand(t *testing.T, f *nativeFixture, p *directorySourcePassEpochOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	coordinator, registry := directorySourceWorkCoordinator(t, f, p)
	source, err := p.observation.Field()
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := DirectorySourcePassEpochField(p.epoch)
	if err != nil {
		t.Fatal(err)
	}
	fields := []identity.FeatureField{source, epoch}
	switch p.mode {
	case "missing epoch commitment":
		fields = fields[:1]
	case "wrong epoch commitment":
		fields[1].Value.Bytes[0] ^= 1
	case "missing source commitment":
		fields = fields[1:]
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := p.FeatureOperations()[0]
	actor, actorKind := f.config.ActorID, authorization.SubjectServiceAccount
	if p.mode == "foreign actor" {
		actor = "other-service"
	}
	// The generation record is the subject; the source actor is not a user and
	// completion must not acquire a creator-user dependency.
	binding := identity.CommandBinding{CommandID: commandID, TenantID: f.config.Scope.TenantID, ActorID: actor, ActorKind: actorKind,
		OperationID: operation.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: f.config.PolicyVersion, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		CorrelationID: "source-pass-epoch-test", RecordID: "source-pass-generation"}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "directory_sync_generation"
	kind := audit.ActorService
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: kind, ID: string(actor)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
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
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: operation},
		SubjectType: subject, Lifecycle: &kernel.LifecyclePlan{EventType: "directory_sync.source_pass_finished.v1", BeforeVersion: 1, AfterVersion: 2},
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func TestDirectorySourcePassEpochNativeCommitReplayAndRollback(t *testing.T) {
	for _, mode := range []string{"exact epoch", "stale epoch", "wrong scope", "wrong connection version", "zero epoch", "missing epoch commitment", "wrong epoch commitment", "missing source commitment", "foreign actor", "foreign owner", "membership child", "reconstructed command", "reconstructed commit command", "expired observation", "stale authority", "late native projection change", "late source revocation", "original abort"} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			created := createDirectoryInventoryGroup(t, f, groups, "PassEpochGroup", "")
			observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			epoch, err := groups.ReadDirectorySourceEpoch(f.ctx, observation)
			if err != nil {
				t.Fatal(err)
			}
			p := &directorySourcePassEpochOwner{groups: groups, observation: observation, epoch: epoch, mode: mode, groupID: groupID(t, created)}
			if mode == "membership child" {
				// The published record profile rejects this foreign owner before
				// Work can exist; it must never reach the source finish fence.
				if _, err := kernel.NewContributorRegistry([]kernel.Contributor{p}); err == nil {
					t.Fatal("membership child registered the native record-scoped finish")
				}
				return
			}
			switch mode {
			case "wrong scope":
				p.epoch.Scope.ConnectionID = "foreign-connection"
			case "wrong connection version":
				p.epoch.ConnectionVersion++
			}
			coordinator, plan := directorySourcePassEpochCommand(t, f, p)
			switch mode {
			case "stale epoch":
				createDirectoryInventoryGroup(t, f, groups, "LaterNativeProjection", "")
			case "zero epoch":
				p.epoch = DirectorySourceEpoch{}
			case "expired observation":
				p.observation.admission.connection.AuthorityValidUntil = time.Now().Add(-time.Second)
			case "stale authority":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.tenant_authorities SET version=version+1 WHERE tenant_id=$1`, string(f.config.Scope.TenantID)); err != nil {
					t.Fatal(err)
				}
			}
			before := directoryEpochProjectionState(t, f)
			var eventsBefore int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.outbox_messages`).Scan(&eventsBefore); err != nil {
				t.Fatal(err)
			}
			result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
			want := 0
			if mode == "exact epoch" {
				want = 1
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 || result.Binding.UserID != "" || result.Binding.AnonymousFlowID != "" || result.Binding.RecordID != "source-pass-generation" {
					t.Fatal("exact native record-scoped epoch did not commit its original generation step", err)
				}
				replay, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || result.Feature == nil || *replay.Feature != *result.Feature {
					t.Fatal("finish did not replay the original native receipt", err)
				}
				if p.applyCalls != 1 || p.finalCalls != 1 {
					t.Fatal("finish replay invoked effects again")
				}
			} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("invalid epoch or source committed")
			}
			var effects, events, committed int
			spec, _ := p.command.Feature()
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM public.directory_source_test_effects),
 (SELECT count(*) FROM public.outbox_messages),
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND state='committed')`, string(spec.Binding.CommandID)).Scan(&effects, &events, &committed); err != nil {
				t.Fatal(err)
			}
			if effects != want || events-eventsBefore != want || committed != want {
				t.Fatal("epoch fence lost atomic effect/outbox/journal outcome", effects, events-eventsBefore, committed)
			}
			if directoryEpochProjectionState(t, f) != before {
				t.Fatal("finish changed or leaked native projections")
			}
			wantEpoch := epoch.Revision
			if mode == "stale epoch" {
				wantEpoch++
			}
			if mode != "stale authority" {
				requireDirectorySourceEpoch(t, f, groups, wantEpoch)
			}
		})
	}
}
