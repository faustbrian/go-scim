//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	scim "github.com/faustbrian/go-scim"
)

// The fake SSO owner commits only a harmless effect. SCIM admission remains a
// dependency, not the SSO consumer checkpoint or current administrator authority.
type managedDirectoryDeletionAcknowledgementOwner struct {
	source     *ManagedDirectoryStartSource
	scope      ConnectionDeletionBulkScope
	command    identity.Command
	mode       string
	applyCalls int
	finalCalls int
	applyErr   error
	finalErr   error
}

var _ kernel.FeatureCommitContributor = (*managedDirectoryDeletionAcknowledgementOwner)(nil)

func (p *managedDirectoryDeletionAcknowledgementOwner) Descriptor() kernel.ContributorDescriptor {
	descriptor := kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion-acknowledge", Version: 1}
	if p.mode == "cleanup profile cannot acknowledge" {
		descriptor.ContractID = "sso.directory-sync-scim-deletion"
	}
	return descriptor
}

func (p *managedDirectoryDeletionAcknowledgementOwner) FeatureOperations() []identity.FeatureOperation {
	operation := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion-acknowledge",
		SchemaID: "sso-directory-sync-scim-deletion-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
	if p.mode == "wrong operation" {
		operation.OperationID = "identity.sso.directory-sync-scim-deletion-other"
	}
	if p.mode == "cleanup profile cannot acknowledge" {
		operation.OperationID = "identity.sso.directory-sync-scim-deletion"
		operation.SchemaID = "sso-directory-sync-scim-deletion-v1"
	}
	return []identity.FeatureOperation{operation}
}

func (p *managedDirectoryDeletionAcknowledgementOwner) transition() kernel.LifecyclePlan {
	transition := kernel.LifecyclePlan{EventType: "sso.directory_sync.scim_deletion_acknowledged.v1", BeforeVersion: 0, AfterVersion: 1}
	switch p.mode {
	case "wrong event":
		transition.EventType = "sso.directory_sync.scim_deletion_reconciled.v1"
	case "wrong version":
		transition.BeforeVersion, transition.AfterVersion = 1, 2
	case "cleanup profile cannot acknowledge":
		transition.EventType = "sso.directory_sync.scim_deletion_reconciled.v1"
		transition.BeforeVersion, transition.AfterVersion = 1, 2
	}
	return transition
}

func (p *managedDirectoryDeletionAcknowledgementOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	spec, ok := command.Feature()
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.FeatureOperations()[0]}
	if !ok || command != p.command || spec.Operation != registration.Operation || plan.Feature == nil || *plan.Feature != registration ||
		plan.SubjectType != "directory_sync" || plan.Lifecycle == nil || *plan.Lifecycle != p.transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedDirectoryDeletionAcknowledgementOwner) require(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.mode == "acknowledgement profile cannot clean up" {
		return p.source.RequirePendingDeletion(ctx, w, p, command, p.scope)
	}
	return p.source.RequirePendingDeletionForAcknowledgement(ctx, w, p, command, p.scope)
}

func (p *managedDirectoryDeletionAcknowledgementOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	p.applyErr = p.require(ctx, w, command)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	transition := p.transition()
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (p *managedDirectoryDeletionAcknowledgementOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	var err error
	switch p.mode {
	case "connection active at final fence":
		_, err = w.Exec(ctx, `UPDATE scim.connections SET state='active'
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, p.scope.args()[:4]...)
	case "trigger changed at final fence":
		_, err = w.Exec(ctx, `UPDATE scim.connection_delete_cascades SET trigger_event_id=$3
 WHERE cascade_id=$1 AND generation=$2`, string(p.scope.CascadeID), p.scope.Generation, strings.Repeat("a", 64))
	case "aggregate changed at final fence":
		_, err = w.Exec(ctx, `UPDATE scim.connection_delete_cascades SET aggregate_version=aggregate_version+1
 WHERE cascade_id=$1 AND generation=$2`, string(p.scope.CascadeID), p.scope.Generation)
	}
	if err != nil {
		return err
	}
	p.finalErr = p.require(ctx, w, command)
	return p.finalErr
}

func (*managedDirectoryDeletionAcknowledgementOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func managedDirectoryDeletionAcknowledgementCommand(t *testing.T, f *managedConnectionAdminFixture, managed *ManagedConnectionService,
	p *managedDirectoryDeletionAcknowledgementOwner, changedField string) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	admin, err := managed.authenticateManagedAdmin(f.ctx, f.admin)
	if err != nil || admin.user != f.actor || admin.tenant != f.tenant {
		t.Fatal("authenticate the real human independently of SCIM admission", err)
	}
	fields := p.scope.featureFields()
	for index := range fields {
		if fields[index].Name == changedField {
			if fields[index].Value.Kind == identity.FeatureUint64 {
				fields[index].Value.Uint64++
			} else {
				fields[index].Value.Text = "different-original-request"
			}
		}
	}
	switch p.mode {
	case "missing field":
		fields = fields[1:]
	case "extra field":
		fields = append(fields, identity.FeatureField{Name: "unexpected", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "value"}})
	case "wrong field type":
		fields[0].Value = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}
	}
	coordinator, registry := directorySourceWorkCoordinator(t, f.nativeFixture, p)
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID, TenantID: admin.tenant, UserID: admin.user,
		ActorID: identity.ActorID(admin.user), ActorKind: authorization.SubjectUser, OperationID: operation.OperationID,
		PolicyID: f.config.PolicyID, PolicyVersion: 1, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		CorrelationID: "managed-directory-deletion-acknowledgement", RecordID: string(p.scope.Connection.ProviderConnectionID)}
	if p.mode == "wrong record" {
		binding.RecordID = "different-connection"
	}
	if p.mode == "different human actor" {
		binding.ActorID = "different-human"
	}
	if strings.HasPrefix(p.mode, "mapped ") {
		original, originalErr := sessionpg.OriginalSessionFields(admin.session.Session)
		if originalErr != nil {
			t.Fatal("map the real authenticated administrator session", originalErr)
		}
		// These are the scalar inputs emitted by PrepareCommandCounters. This
		// source guard does not own the SSO counter plan or grant rate allowance.
		auxiliary := append(original,
			identity.FeatureField{Name: "counter.network", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "192.0.2.1"}},
			identity.FeatureField{Name: "counter.session", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: ""}},
			identity.FeatureField{Name: "counter.prepared-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: time.Now().UTC().Truncate(time.Microsecond)}},
			identity.FeatureField{Name: "counter.key-versions", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{0, 0, 0, 1}}})
		switch p.mode {
		case "mapped missing session":
			auxiliary = auxiliary[len(original):]
		case "mapped incomplete session":
			auxiliary = auxiliary[1:]
		case "mapped unknown session field":
			auxiliary = append(auxiliary, identity.FeatureField{Name: "source-session.unexpected", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "value"}})
		case "mapped unknown counter field":
			auxiliary = append(auxiliary, identity.FeatureField{Name: "counter.unexpected", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "value"}})
		}
		for index := range auxiliary {
			if p.mode == "mapped anonymous session" && auxiliary[index].Name == "source-session.authentication.kind" {
				auxiliary[index].Value = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(session.AuthenticationAnonymous)}
			}
			if auxiliary[index].Name == strings.TrimPrefix(p.mode, "mapped malformed ") {
				auxiliary[index].Value = identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}
			}
		}
		for index := range auxiliary {
			if auxiliary[index].Name == strings.TrimPrefix(p.mode, "mapped missing ") {
				auxiliary = append(auxiliary[:index:index], auxiliary[index+1:]...)
				break
			}
		}
		fields = append(fields, auxiliary...)
		p.command, err = identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields}, f.admin.Bearer)
	} else {
		p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
	}
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	transition := p.transition()
	before, after := "0", "1"
	if transition.BeforeVersion == 1 {
		before, after = "1", "2"
	}
	const subject = "directory_sync"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": before, "aggregate.after_version": after, "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, operation, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(),
		Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: operation}, SubjectType: subject, Lifecycle: &transition,
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func TestManagedDirectoryDeletionAcknowledgementFencesExactAdmissionInNativeWork(t *testing.T) {
	cases := []struct{ name, changedField string }{
		{name: "exact pending admission"},
		{name: "mapped exact pending admission"},
		{name: "mapped missing session"},
		{name: "mapped incomplete session"},
		{name: "mapped anonymous session"},
		{name: "mapped unknown session field"},
		{name: "mapped unknown counter field"},
		{name: "foreign selector"},
		{name: "still-active sibling"},
		{name: "wrong operation"},
		{name: "wrong record"},
		{name: "wrong event"},
		{name: "wrong version"},
		{name: "different human actor"},
		{name: "missing field"},
		{name: "extra field"},
		{name: "wrong field type"},
		{name: "cleanup profile cannot acknowledge"},
		{name: "acknowledgement profile cannot clean up"},
		{name: "connection active at final fence"},
		{name: "trigger changed at final fence"},
		{name: "aggregate changed at final fence"},
	}
	for _, field := range []string{"tenant", "organization", "provider", "connection", "cascade", "trigger-event", "generation", "aggregate-version"} {
		cases = append(cases, struct{ name, changedField string }{name: "mismatched original " + field, changedField: "connection-deletion." + field})
	}
	for _, field := range []string{"counter.network", "counter.session", "counter.prepared-at", "counter.key-versions"} {
		cases = append(cases,
			struct{ name, changedField string }{name: "mapped missing " + field},
			struct{ name, changedField string }{name: "mapped malformed " + field})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, managed := managedGroupCreateFixture(t)
			installManagedDeletionAdmissionFixture(t, f.nativeFixture)
			created, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "deletion-ack-provider", "deletion-ack-create"))
			if err != nil {
				t.Fatal("create the real managed source", err)
			}
			sibling, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "deletion-ack-sibling", "deletion-ack-sibling-create"))
			if err != nil {
				t.Fatal("create an independently live sibling", err)
			}
			admission := finishManagedDeletionBulkScope(t, f, managed, created)
			requested, selected := admission, admission.Connection
			if tc.name == "foreign selector" {
				selected = sibling.Connection.Scope()
			}
			if tc.name == "still-active sibling" {
				requested.Connection = sibling.Connection.Scope()
				selected = requested.Connection
			}
			source, err := managed.SelectDirectoryStartSource(scim.Scope{TenantID: selected.TenantID, OrganizationID: selected.OrganizationID,
				ProviderID: string(selected.ProviderID), ConnectionID: string(selected.ProviderConnectionID)})
			if err != nil {
				t.Fatal("select the real managed source without provisioning credentials", err)
			}
			owner := &managedDirectoryDeletionAcknowledgementOwner{source: source, scope: requested, mode: tc.name}
			coordinator, plan := managedDirectoryDeletionAcknowledgementCommand(t, f, managed, owner, tc.changedField)
			before := managedDirectoryDeletionSourceState(t, f)
			result, err := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			wantEffects, wantFinal := 0, 0
			if tc.name == "exact pending admission" || tc.name == "mapped exact pending admission" {
				wantEffects, wantFinal = 1, 1
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || owner.applyErr != nil || owner.finalErr != nil ||
					result.Feature == nil || result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 1 {
					t.Fatal("exact pending deletion did not pass both acknowledgement fences", result.Outcome, err)
				}
			} else {
				if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(err, new(identity.ForbiddenError)) {
					t.Fatal("changed admission or profile did not produce a typed rollback", result.Outcome, err)
				}
				if strings.HasSuffix(tc.name, "at final fence") {
					wantFinal = 1
					if owner.applyErr != nil || !errors.As(owner.finalErr, new(identity.ForbiddenError)) {
						t.Fatal("final admission drift was not rejected after the provisional effect", owner.applyErr, owner.finalErr)
					}
				} else if !errors.As(owner.applyErr, new(identity.ForbiddenError)) {
					t.Fatal("invalid admission or profile was not rejected during Apply", owner.applyErr)
				}
			}
			replay, replayErr := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			if replayErr != nil || replay.Validate() != nil || replay.Outcome != result.Outcome ||
				replay.Feature == nil || result.Feature == nil || *replay.Feature != *result.Feature || owner.applyCalls != 1 || owner.finalCalls != wantFinal {
				t.Fatal("retry changed the outcome or repeated acknowledgement callbacks", replay.Outcome, replayErr)
			}
			var effects int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.directory_source_test_effects`).Scan(&effects); err != nil || effects != wantEffects {
				t.Fatal("the harmless SSO effect did not obey the final fence", effects, err)
			}
			if after := managedDirectoryDeletionSourceState(t, f); after != before {
				t.Fatal("acknowledgement admission changed SCIM state or consumer acknowledgements")
			}
		})
	}
}
