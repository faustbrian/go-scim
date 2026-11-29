//go:build integration

package scimpostgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// This native contributor proves the borrowed-Work policy boundary. Actual
// human session and provider policy admission remain the SSO owner's concern.
type managedMembershipRemovalPolicyWorkOwner struct {
	service       *ManagedConnectionService
	scope         SSOProviderDeletionManagedMembershipRemovalScope
	originalScope SSOProviderDeletionManagedMembershipRemovalScope
	command       identity.Command
	recordID      string
	reconstruct   bool
	foreignOwner  bool
	finalFault    string
	applyCalls    int
	finalCalls    int
	applyErr      error
	finalErr      error
}

func (*managedMembershipRemovalPolicyWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return SSOProviderDeletionManagedMembershipRemovalDescriptor()
}

func (*managedMembershipRemovalPolicyWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SSOProviderDeletionManagedMembershipRemovalOperation()}
}

func (p *managedMembershipRemovalPolicyWorkOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.originalScope.Transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedMembershipRemovalPolicyWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	if p.reconstruct {
		spec, _ := command.Feature()
		command, _ = identity.NewFeatureCommand(spec)
	}
	var owner kernel.FeatureExecutionContributor = p
	if p.foreignOwner {
		copyOfOwner := *p
		owner = &copyOfOwner
	}
	p.applyErr = p.service.RequireSSOProviderDeletionManagedMembershipRemovalPolicy(ctx, w, owner, command, p.scope)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.originalScope.ContributionVersion, AfterVersion: p.originalScope.ContributionVersion + 1}, nil
}

func (p *managedMembershipRemovalPolicyWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	scope := p.scope
	switch p.finalFault {
	case "changed final scope":
		scope.ResourceVersion++
	case "reconstructed final command":
		spec, _ := command.Feature()
		command, _ = identity.NewFeatureCommand(spec)
	case "late connection reactivation":
		_, err := w.Exec(ctx, `UPDATE scim.connections SET state='active'
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
			string(scope.Scope.TenantID), string(scope.Scope.OrganizationID), string(scope.Scope.ProviderID), string(scope.Scope.ProviderConnectionID))
		if err != nil {
			return err
		}
	case "late resource replacement":
		_, err := w.Exec(ctx, `UPDATE scim.users SET generation=generation+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
			string(scope.Scope.TenantID), string(scope.Scope.OrganizationID), string(scope.Scope.ProviderID), string(scope.Scope.ProviderConnectionID), scope.ResourceID)
		if err != nil {
			return err
		}
	}
	p.finalErr = p.service.RequireSSOProviderDeletionManagedMembershipRemovalPolicy(ctx, w, p, command, scope)
	return p.finalErr
}

func (*managedMembershipRemovalPolicyWorkOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	// Retained authority is a policy prerequisite, not an original-effect receipt.
	return kernel.RecoveryUnknown, nil
}

func managedMembershipRemovalPolicyCommand(t *testing.T, f *managedConnectionAdminFixture, p *managedMembershipRemovalPolicyWorkOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	p.originalScope = p.scope
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, p})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, f.config.Coordinator)
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := SSOProviderDeletionManagedMembershipRemovalOperation()
	binding := identity.CommandBinding{CommandID: commandID, TenantID: p.scope.Scope.TenantID, UserID: f.actor, ActorID: identity.ActorID(f.actor), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "scim-managed-membership-removal-policy", RecordID: p.scope.RecordID()}
	if p.recordID != "" {
		binding.RecordID = p.recordID
	}
	fields, err := p.scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "scim_managed_membership_removal_policy"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(f.actor)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": strconv.FormatUint(p.scope.ContributionVersion, 10), "aggregate.after_version": strconv.FormatUint(p.scope.ContributionVersion+1, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := p.scope.Transition()
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func managedMembershipRemovalPolicyFixture(t *testing.T, tombstone bool) (*managedConnectionAdminFixture, *managedMembershipRemovalPolicyWorkOwner) {
	t.Helper()
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	installSSOProviderConnectionAdmissionFenceFixture(t, f.nativeFixture)
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-removal-provider", "managed-removal-connection"))
	if err != nil || connection.Connection.DeprovisionPolicy() != scim.RemoveMembership {
		t.Fatal("create native managed connection with retained RemoveMembership metadata", err)
	}
	created, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: connection.Bearer, IdempotencyKey: "managed-removal-person",
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-removal-person"}`)})
	if err != nil || created.Status != 201 {
		t.Fatal("create retained User through actual managed provisioning", err)
	}
	resourceID := parseNativeUser(t, created).ID
	var userID string
	var generation uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id,generation FROM scim.users
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
		string(f.tenant), string(f.organization), string(connection.Connection.Scope().ProviderID), string(connection.Connection.Scope().ProviderConnectionID), resourceID).Scan(&userID, &generation); err != nil {
		t.Fatal("observe exact retained resource binding and generation", err)
	}
	seedManagedWithdrawalMember(t, f, userID)
	seedManagedWithdrawalGrant(t, f, userID, string(connection.Connection.Scope().ProviderID), string(connection.Connection.Scope().ProviderConnectionID), resourceID)
	retirement := connectionRetirementOwner(t, service, connection.Connection)
	coordinator, plan := connectionRetirementCommand(t, f, retirement)
	if result, err := executeDirectorySourceWork(f.ctx, coordinator, retirement.command, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted || retirement.result.Version != 2 {
		t.Fatal("retire original native connection while retaining its metadata and User", err)
	}
	p := &managedMembershipRemovalPolicyWorkOwner{service: service, scope: SSOProviderDeletionManagedMembershipRemovalScope{
		Scope: connection.Connection.Scope(), CascadeID: retirement.scope.CascadeID, CascadeGeneration: 1,
		ResourceID: resourceID, UserID: identity.UserID(userID), ConnectionVersion: retirement.result.Version, ResourceVersion: generation, MemberVersion: 1, ContributionVersion: 1,
	}}
	if tombstone {
		admitConnectionSettlement(t, f, SSOProviderConnectionSettlementScope{Inventory: SSOProviderConnectionInventoryScope{
			TenantID: f.tenant, OrganizationID: f.organization, ProviderID: p.scope.Scope.ProviderID}, CascadeID: p.scope.CascadeID, Generation: p.scope.CascadeGeneration})
	}
	return f, p
}

func managedMembershipRemovalPolicyRetainedState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var records string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,organization_id,provider_id,connection_id,resource_id) FROM scim.users u),
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'contributions',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id) FROM organization.directory_membership_grants g)
 )::text`).Scan(&records); err != nil {
		t.Fatal("capture exact resource and membership history without disclosing contents", err)
	}
	return records + connectionSettlementRetainedState(t, f)
}

func TestSSOProviderDeletionManagedMembershipRemovalPolicyNativeWorkRetainsAuthorityWithoutMutatingOrganization(t *testing.T) {
	f, p := managedMembershipRemovalPolicyFixture(t, true)
	before := managedMembershipRemovalPolicyRetainedState(t, f)
	coordinator, plan := managedMembershipRemovalPolicyCommand(t, f, p)
	result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 || p.applyCalls != 1 || p.finalCalls != 1 || p.applyErr != nil || p.finalErr != nil {
		t.Fatal("exact original human SSO Work did not admit retained policy in both Apply and final check", err, p.applyErr, p.finalErr)
	}
	if managedMembershipRemovalPolicyRetainedState(t, f) != before {
		t.Fatal("read-only SCIM policy proof mutated retained connection, User, provider, membership or contribution")
	}
	replay, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || *replay.Feature != *result.Feature || p.applyCalls != 1 || p.finalCalls != 1 || managedMembershipRemovalPolicyRetainedState(t, f) != before {
		t.Fatal("original command replay reran policy or changed retained authority instead of returning its journal receipt", err)
	}
	if err := p.service.RequireSSOProviderDeletionManagedMembershipRemovalPolicy(f.ctx, kernel.Work{}, p, p.command, p.scope); err == nil {
		t.Fatal("a naked retained row granted policy authority outside the admitted Work")
	}
}

func TestSSOProviderDeletionManagedMembershipRemovalPolicyNativeWorkRejectsChangedAuthorityAndRollsBack(t *testing.T) {
	for _, mode := range []string{
		"active connection", "configured connection only", "missing provider tombstone", "inactive source without deletion provenance", "wrong cascade", "wrong connection version", "wrong resource", "wrong user", "wrong resource version", "rebound retained user",
		"foreign record", "changed original scope", "changed original member version", "changed original contribution version", "foreign owner", "reconstructed command",
		"changed final scope", "reconstructed final command", "late connection reactivation", "late resource replacement",
	} {
		t.Run(mode, func(t *testing.T) {
			f, p := managedMembershipRemovalPolicyFixture(t, mode != "missing provider tombstone" && mode != "inactive source without deletion provenance")
			scope := p.scope
			execFixture := func(query string, args ...any) {
				t.Helper()
				if _, err := f.pool.Raw().Exec(f.ctx, query, args...); err != nil {
					t.Fatal("prepare exact rejected retained-state fixture", err)
				}
			}
			switch mode {
			case "active connection":
				execFixture(`UPDATE scim.connections SET state='active' WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(scope.Scope.ProviderConnectionID))
			case "configured connection only":
				execFixture(`DELETE FROM scim.managed_connections WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(scope.Scope.ProviderConnectionID))
			case "inactive source without deletion provenance":
				execFixture(`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active) VALUES($1,$2,$3,1,1,false)`, string(f.tenant), string(f.organization), string(scope.Scope.ProviderID))
			case "wrong cascade":
				var err error
				p.scope.CascadeID, err = identity.NewCascadeID()
				if err != nil {
					t.Fatal(err)
				}
			case "wrong connection version":
				p.scope.ConnectionVersion++
			case "wrong resource":
				p.scope.ResourceID = "AAAAAAAAAAAAAAAAAAAABw"
			case "wrong user":
				p.scope.UserID = f.actor
			case "wrong resource version":
				p.scope.ResourceVersion++
			case "rebound retained user":
				execFixture(`UPDATE scim.users SET user_id=$3 WHERE tenant_id=$1 AND resource_id=$2`, string(f.tenant), scope.ResourceID, string(f.actor))
			case "foreign record":
				p.recordID = "AAAAAAAAAAAAAAAAAAAABw"
			}
			before := managedMembershipRemovalPolicyRetainedState(t, f)
			coordinator, plan := managedMembershipRemovalPolicyCommand(t, f, p)
			switch mode {
			case "changed original scope":
				p.scope.CascadeGeneration++
			case "changed original member version":
				p.scope.MemberVersion++
			case "changed original contribution version":
				p.scope.ContributionVersion++
			case "foreign owner":
				p.foreignOwner = true
			case "reconstructed command":
				p.reconstruct = true
			case "changed final scope", "reconstructed final command", "late connection reactivation", "late resource replacement":
				p.finalFault = mode
			}
			result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("changed or missing retained authority committed the managed membership policy proof")
			}
			if managedMembershipRemovalPolicyRetainedState(t, f) != before {
				t.Fatal("rejected Work or final invalidation changed retained SCIM or organization state")
			}
			if p.finalFault != "" {
				if p.applyCalls != 1 || p.applyErr != nil || p.finalCalls != 1 || p.finalErr == nil {
					t.Fatal("final rejection did not first admit Apply and reach the final policy fence", p.applyErr, p.finalErr)
				}
			} else if p.applyCalls != 1 || p.applyErr == nil || p.finalCalls != 0 {
				t.Fatal("invalid retained authority was not rejected at the borrowed Apply boundary", p.applyErr, p.finalErr)
			}
		})
	}
}
