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
	scim "github.com/faustbrian/go-scim"
)

// This participant owns only a harmless generation effect. Pending SCIM
// admission is a dependency of its separately authorized SSO cleanup Work,
// not provisioning permission or a consumer acknowledgement.
type managedDirectoryDeletionSourceWorkOwner struct {
	source     *ManagedDirectoryStartSource
	scope      ConnectionDeletionBulkScope
	command    identity.Command
	mode       string
	applyCalls int
	finalCalls int
	applyErr   error
	finalErr   error
}

var _ kernel.FeatureCommitContributor = (*managedDirectoryDeletionSourceWorkOwner)(nil)

func (*managedDirectoryDeletionSourceWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion", Version: 1}
}

func (*managedDirectoryDeletionSourceWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion",
		SchemaID: "sso-directory-sync-scim-deletion-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}}
}

func (p *managedDirectoryDeletionSourceWorkOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	spec, ok := command.Feature()
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.FeatureOperations()[0]}
	lifecycle := kernel.LifecyclePlan{EventType: "sso.directory_sync.scim_deletion_reconciled.v1", BeforeVersion: 1, AfterVersion: 2}
	if !ok || command != p.command || spec.Operation != registration.Operation || plan.Feature == nil || *plan.Feature != registration ||
		plan.SubjectType != "directory_sync" || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedDirectoryDeletionSourceWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	p.applyErr = p.source.RequirePendingDeletion(ctx, w, p, command, p.scope)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 1, AfterVersion: 2}, nil
}

func (p *managedDirectoryDeletionSourceWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	if command != p.command {
		return identity.ForbiddenError{}
	}
	var err error
	switch p.mode {
	case "connection active at final fence":
		_, err = w.Exec(ctx, `UPDATE scim.connections SET state='active'
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, p.scope.args()[:4]...)
	case "trigger changed at final fence":
		_, err = w.Exec(ctx, `UPDATE scim.connection_delete_cascades SET trigger_event_id=$3
 WHERE cascade_id=$1 AND generation=$2`, string(p.scope.CascadeID), p.scope.Generation, strings.Repeat("a", 64))
	}
	if err != nil {
		return err
	}
	p.finalErr = p.source.RequirePendingDeletion(ctx, w, p, command, p.scope)
	return p.finalErr
}

func (*managedDirectoryDeletionSourceWorkOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func managedDirectoryDeletionSourceWorkCommand(t *testing.T, f *managedConnectionAdminFixture, managed *ManagedConnectionService,
	p *managedDirectoryDeletionSourceWorkOwner, commandScope ConnectionDeletionBulkScope, changedField string) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	admin, err := managed.authenticateManagedAdmin(f.ctx, f.admin)
	if err != nil || admin.user != f.actor || admin.tenant != f.tenant {
		t.Fatal("authenticate the existing human administrator independently of source admission", err)
	}
	fields := commandScope.featureFields()
	for index := range fields {
		if fields[index].Name != changedField {
			continue
		}
		if fields[index].Value.Kind == identity.FeatureUint64 {
			fields[index].Value.Uint64++
		} else {
			fields[index].Value.Text = "different-original-request"
		}
	}
	if changedField == "missing field" {
		fields = fields[1:]
	}
	coordinator, registry := directorySourceWorkCoordinator(t, f.nativeFixture, p)
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	generationID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID, TenantID: admin.tenant, UserID: admin.user,
		ActorID: identity.ActorID(admin.user), ActorKind: authorization.SubjectUser, OperationID: operation.OperationID,
		PolicyID: f.config.PolicyID, PolicyVersion: 1, SchemaID: operation.SchemaID, SchemaVersion: 1,
		CorrelationID: "managed-directory-deletion-source", RecordID: string(generationID)}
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
		Lifecycle: &kernel.LifecyclePlan{EventType: "sso.directory_sync.scim_deletion_reconciled.v1", BeforeVersion: 1, AfterVersion: 2},
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func TestManagedDirectoryDeletionSourceFencesExactPendingAdmissionInNativeWork(t *testing.T) {
	cases := []struct {
		name         string
		changedField string
	}{
		{name: "exact pending admission"},
		{name: "still-active sibling"},
		{name: "foreign selector"},
		{name: "changed generation"},
		{name: "changed trigger"},
		{name: "changed cascade"},
		{name: "changed aggregate version"},
		{name: "connection active at final fence"},
		{name: "trigger changed at final fence"},
		{name: "missing original request field", changedField: "missing field"},
	}
	for _, field := range []string{"tenant", "organization", "provider", "connection", "cascade", "trigger-event", "generation", "aggregate-version"} {
		cases = append(cases, struct {
			name         string
			changedField string
		}{name: "mismatched original " + field, changedField: "connection-deletion." + field})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, managed := managedGroupCreateFixture(t)
			installManagedDeletionAdmissionFixture(t, f.nativeFixture)
			created, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "deletion-source-provider", "deletion-source-create"))
			if err != nil {
				t.Fatal("create the real managed source", err)
			}
			sibling, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "deletion-source-sibling", "deletion-source-sibling-create"))
			if err != nil {
				t.Fatal("create an independently live sibling", err)
			}
			admission := finishManagedDeletionBulkScope(t, f, managed, created)
			requested := admission
			selected := admission.Connection
			switch tc.name {
			case "still-active sibling":
				requested.Connection = sibling.Connection.Scope()
				selected = requested.Connection
			case "foreign selector":
				selected = sibling.Connection.Scope()
			case "changed generation":
				requested.Generation++
			case "changed trigger":
				requested.TriggerEventID = strings.Repeat("a", 64)
			case "changed cascade":
				requested.CascadeID = "AAAAAAAAAAAAAAAAAAAAAQ"
			case "changed aggregate version":
				requested.AggregateVersion++
			}
			sourceScope := scim.Scope{TenantID: selected.TenantID, OrganizationID: selected.OrganizationID,
				ProviderID: string(selected.ProviderID), ConnectionID: string(selected.ProviderConnectionID)}
			source, err := managed.SelectDirectoryStartSource(sourceScope)
			if err != nil {
				t.Fatal("select the exact managed owner without provisioning credentials", err)
			}
			owner := &managedDirectoryDeletionSourceWorkOwner{source: source, scope: requested, mode: tc.name}
			coordinator, plan := managedDirectoryDeletionSourceWorkCommand(t, f, managed, owner, requested, tc.changedField)
			before := managedDirectoryDeletionSourceState(t, f)
			result, err := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			wantEffects, wantFinal := 0, 0
			if tc.name == "exact pending admission" {
				wantEffects, wantFinal = 1, 1
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || owner.applyErr != nil || owner.finalErr != nil ||
					result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 {
					t.Fatal("real exact pending deletion did not admit the SSO-owned generation change", result.Outcome, err)
				}
			} else {
				if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(err, new(identity.ForbiddenError)) {
					t.Fatal("foreign or changed pending admission did not produce a typed known rollback", result.Outcome, err)
				}
				switch tc.name {
				case "connection active at final fence", "trigger changed at final fence":
					wantFinal = 1
					if owner.applyErr != nil || !errors.As(owner.finalErr, new(identity.ForbiddenError)) {
						t.Fatal("late pending-source drift was not rejected by the actual final callback", owner.applyErr, owner.finalErr)
					}
				default:
					if !errors.As(owner.applyErr, new(identity.ForbiddenError)) {
						t.Fatal("invalid pending-source dependency was not denied by the actual Apply callback", owner.applyErr)
					}
				}
			}
			replay, replayErr := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			if replayErr != nil || replay.Validate() != nil || replay.Outcome != result.Outcome ||
				replay.Feature == nil || result.Feature == nil || *replay.Feature != *result.Feature || owner.applyCalls != 1 || owner.finalCalls != wantFinal {
				t.Fatal("exact retry lost the original outcome or repeated source callbacks", replay.Outcome, replayErr)
			}
			var effects int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.directory_source_test_effects`).Scan(&effects); err != nil || effects != wantEffects {
				t.Fatal("the SSO-owned effect escaped a denied final fence or disappeared from a successful commit", effects, err)
			}
			if after := managedDirectoryDeletionSourceState(t, f); after != before {
				t.Fatal("pending-source fencing changed SCIM state, projections, membership or admission acknowledgements")
			}
		})
	}
}

func managedDirectoryDeletionSourceState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM scim.connections c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM scim.managed_connections m),
 'admissions',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades d),
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY to_jsonb(u)::text) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM scim.groups g),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m))::text`).Scan(&state); err != nil {
		t.Fatal("snapshot the SCIM owners without the SSO-owned test effect and command journal", err)
	}
	return state
}
