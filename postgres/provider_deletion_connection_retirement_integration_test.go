//go:build integration

package scimpostgres

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// This contributor proves the public borrowed-Work boundary. The SSO owner,
// not this native adapter fixture, authenticates the admitted provider cascade.
type connectionRetirementWorkOwner struct {
	service      *ManagedConnectionService
	scope        SSOProviderDeletionConnectionRetirementScope
	current      organization.CredentialAuthorityObservation
	command      identity.Command
	recordID     string
	result       SSOProviderDeletionConnectionRetirementResult
	reconstruct  bool
	foreignOwner bool
	denyFinal    bool
	finalFault   string
	applyCalls   int
	applyErr     error
	finalErr     error
}

func (*connectionRetirementWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return SSOProviderDeletionConnectionRetirementDescriptor()
}

func (*connectionRetirementWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SSOProviderDeletionConnectionRetirementOperation()}
}

func (p *connectionRetirementWorkOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.scope.Transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *connectionRetirementWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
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
	p.result, p.applyErr = p.service.RetireSSOProviderConnection(ctx, w, owner, command, p.scope, p.current)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedVersion, AfterVersion: p.result.Version}, nil
}

func (p *connectionRetirementWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.denyFinal || command != p.command {
		p.finalErr = identity.ForbiddenError{}
		return p.finalErr
	}
	scope, current := p.scope, p.current
	switch p.finalFault {
	case "reconstructed final command":
		spec, _ := command.Feature()
		command, _ = identity.NewFeatureCommand(spec)
	case "changed final scope":
		scope.Scope.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAABw"
	case "stale final actor":
		current.Actor.AuthorizationVersion++
	case "late reactivation":
		args := ssoProviderRetirementConnectionArgs(scope)
		if _, err := w.Exec(ctx, `UPDATE scim.connections SET state='active' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, args...); err != nil {
			return err
		}
	}
	p.finalErr = p.service.RequireSSOProviderConnectionRetirement(ctx, w, p, command, scope, current)
	return p.finalErr
}

func (*connectionRetirementWorkOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	// A connection's latest state cannot establish a command's original result.
	return kernel.RecoveryUnknown, nil
}

func connectionRetirementCommand(t *testing.T, f *managedConnectionAdminFixture, p *connectionRetirementWorkOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	var err error
	p.current, err = p.service.organizations.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: f.tenant, OrganizationID: f.organization, ActorID: f.actor})
	if err != nil {
		t.Fatal("observe actual current actor", err)
	}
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
	op := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID, TenantID: p.scope.Scope.TenantID, UserID: f.actor, ActorID: identity.ActorID(f.actor), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "scim-connection-retirement", RecordID: string(p.scope.CascadeID)}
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
	const subject = "scim_connection_retirement"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(f.actor)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": strconv.FormatUint(p.scope.ExpectedVersion, 10), "aggregate.after_version": strconv.FormatUint(p.scope.ExpectedVersion+1, 10), "retention.class": "protected"}})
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

func connectionRetirementOwner(t *testing.T, service *ManagedConnectionService, connection scim.ConnectionRecord) *connectionRetirementWorkOwner {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	return &connectionRetirementWorkOwner{service: service, scope: SSOProviderDeletionConnectionRetirementScope{Scope: connection.Scope(), CascadeID: cascade, CascadeGeneration: 1, ExpectedVersion: connection.Version()}}
}

func connectionRetirementState(t *testing.T, f *managedConnectionAdminFixture, connection scim.ConnectionID) (string, string) {
	t.Helper()
	var selected, conserved string
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT jsonb_build_array(c.state,c.version)::text FROM scim.connections c WHERE c.connection_id=$1),
 jsonb_build_object(
 'connections',(SELECT jsonb_agg(CASE WHEN c.connection_id=$1 THEN to_jsonb(c)-'state'-'version' ELSE to_jsonb(c) END ORDER BY tenant_id,organization_id,provider_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,provider_id,connection_id) FROM scim.managed_connections m),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'scim_users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,resource_id) FROM scim.groups g),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'directory_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id,connection_id,resource_id) FROM organization.directory_membership_grants g)
 )::text`, string(connection)).Scan(&selected, &conserved)
	if err != nil {
		t.Fatal("capture exact retained records without disclosing contents", err)
	}
	return selected, conserved
}

func TestSSOProviderConnectionRetirementNativeWorkDeniesOnlyExactBearerAndReplaysOriginal(t *testing.T) {
	f, service := managedGroupCreateFixture(t)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	createConnection := func(provider scim.ProviderID, key string) ConnectionCreateResult {
		t.Helper()
		out, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, provider, key))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	selected := createConnection("retired-provider", "retired-connection")
	sibling := createConnection("retired-provider", "sibling-connection")
	foreign := createConnection("foreign-provider", "foreign-connection")
	created, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: selected.Bearer, IdempotencyKey: "retirement-user", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"Retained"}`)})
	if err != nil {
		t.Fatal(err)
	}
	userID := parseNativeUser(t, created).ID
	seedManagedWithdrawalMember(t, f, userID)
	seedManagedWithdrawalGrant(t, f, userID, "retired-provider", string(selected.Connection.Scope().ProviderConnectionID), userID)
	_, _ = managedGroupReplaceSeed(t, f, service, selected.Bearer, "retirement-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Retained group","members":[{"value":"`+userID+`","type":"User"}]}`)
	before, conserved := connectionRetirementState(t, f, selected.Connection.Scope().ProviderConnectionID)
	p := connectionRetirementOwner(t, service, selected.Connection)
	p.recordID = string(selected.Connection.Scope().ProviderConnectionID)
	coordinator, plan := connectionRetirementCommand(t, f, p)
	result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding.RecordID != p.recordID || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 || p.result.Version != 2 {
		t.Fatal("exact admitted Work did not retire one native connection", err, p.applyErr, p.finalErr)
	}
	after, retained := connectionRetirementState(t, f, selected.Connection.Scope().ProviderConnectionID)
	if before == after || after != `["revoked", 2]` || retained != conserved {
		t.Fatal("retirement changed more than exact connection state/version or lost original command history")
	}
	get := scim.Request{Operation: scim.UserGet, ResourceID: userID, Credential: selected.Bearer}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, get); err == nil || out.Status != 0 {
		t.Fatal("old exact bearer retained runtime authority")
	}
	for _, other := range []ConnectionCreateResult{sibling, foreign} {
		if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: other.Bearer}); err != nil || out.Status != 200 {
			t.Fatal("unrelated known connection lost credential authority", err)
		}
	}
	// Replay is from the native command journal, not this contributor's memory
	// or an active-row predicate. Losing the local result must not matter.
	p.result = SSOProviderDeletionConnectionRetirementResult{}
	replay, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err != nil || replay.Binding.RecordID != p.recordID || replay.Feature == nil || *replay.Feature != *result.Feature || p.applyCalls != 1 {
		t.Fatal("retired-row retry did not return immutable original native result", err)
	}
	var commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id)
 JOIN audit.records r ON r.record_id=a.event_id
 WHERE c.purpose=$1 AND c.state='committed' AND r.subject_id=$2
 AND convert_from(r.canonical_record,'UTF8')::jsonb->'attributes'->>'aggregate.before_version'='1'
 AND convert_from(r.canonical_record,'UTF8')::jsonb->'attributes'->>'aggregate.after_version'='2'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id)
 JOIN public.outbox_messages m ON m.id=o.effect_id
 WHERE c.purpose=$1 AND c.state='committed'
 AND convert_from(m.payload,'UTF8')::jsonb->>'subject_id'=$2
 AND convert_from(m.payload,'UTF8')::jsonb->>'before_version'='1'
 AND convert_from(m.payload,'UTF8')::jsonb->>'after_version'='2')`, p.FeatureOperations()[0].OperationID, p.recordID).Scan(&commands, &audits, &events); err != nil || commands != 1 || audits != 1 || events != 1 {
		t.Fatal("retirement/replay did not retain exactly one original journal, exact connection-subject audit and event", err)
	}
	// A different command cannot take credit for the predecessor's retirement,
	// even with its current revoked row and version. Only original journal
	// custody can return that success.
	otherCommand := connectionRetirementOwner(t, service, selected.Connection)
	otherCommand.scope.ExpectedVersion = 2
	otherCoordinator, otherPlan := connectionRetirementCommand(t, f, otherCommand)
	if result, err := executeDirectorySourceWork(f.ctx, otherCoordinator, otherCommand.command, otherPlan); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a different command inferred its own success from a retired connection")
	}
	if state, retained := connectionRetirementState(t, f, selected.Connection.Scope().ProviderConnectionID); state != after || retained != conserved {
		t.Fatal("a different command rewrote the retained retirement or history")
	}
}

func TestSSOProviderConnectionRetirementNativeWorkRejectsForeignAuthorityAndRollsBack(t *testing.T) {
	for _, mode := range []string{"foreign actor", "zero authority", "stale organization", "foreign owner", "reconstructed command", "mismatched scope", "foreign record", "aliased record", "wrong provider", "wrong organization", "wrong tenant", "stale connection", "final denial", "reconstructed final command", "changed final scope", "stale final actor", "late reactivation"} {
		t.Run(mode, func(t *testing.T) {
			f, service := managedGroupCreateFixture(t)
			installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
			selected, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "retirement-provider", "retirement-rejected"))
			if err != nil {
				t.Fatal(err)
			}
			before, conserved := connectionRetirementState(t, f, selected.Connection.Scope().ProviderConnectionID)
			p := connectionRetirementOwner(t, service, selected.Connection)
			switch mode {
			case "foreign record":
				p.recordID = "AAAAAAAAAAAAAAAAAAAABw"
			case "aliased record":
				p.recordID = string(selected.Connection.Scope().ProviderConnectionID) + "-alias"
			case "wrong provider":
				p.scope.Scope.ProviderID = "foreign-provider"
			case "wrong organization":
				p.scope.Scope.OrganizationID = "AAAAAAAAAAAAAAAAAAAABw"
			case "wrong tenant":
				p.scope.Scope.TenantID = "AAAAAAAAAAAAAAAAAAAABw"
			case "stale connection":
				p.scope.ExpectedVersion++
			}
			coordinator, plan := connectionRetirementCommand(t, f, p)
			switch mode {
			case "foreign actor":
				p.current.Actor.UserID = "AAAAAAAAAAAAAAAAAAAABw"
			case "zero authority":
				p.current = organization.CredentialAuthorityObservation{}
			case "stale organization":
				p.current.Version++
			case "foreign owner":
				p.foreignOwner = true
			case "reconstructed command":
				p.reconstruct = true
			case "mismatched scope":
				p.scope.CascadeGeneration++
			case "final denial":
				p.denyFinal = true
			case "reconstructed final command", "changed final scope", "stale final actor", "late reactivation":
				p.finalFault = mode
			}
			result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("invalid current authority or final denial committed connection retirement")
			}
			if after, retained := connectionRetirementState(t, f, selected.Connection.Scope().ProviderConnectionID); after != before || retained != conserved {
				t.Fatal("rejected or rolled-back Work changed native retained records")
			}
			if (mode == "final denial" || p.finalFault != "") && (p.applyErr != nil || p.result.Version != 2 || p.finalErr == nil) {
				t.Fatal("rollback case never reached provisional retirement and final fence")
			}
			if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: selected.Bearer}); err != nil || out.Status != 200 {
				t.Fatal("rejected retirement denied original credential", err)
			}
		})
	}
}

func TestSSOProviderConnectionRetirementNativeLostCommitReplaysOriginal(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "retirement-provider", "retirement-lost"))
	if err != nil {
		t.Fatal(err)
	}
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f, service, func(c *database.PoolConfig) error {
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &managedRotationFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	p := connectionRetirementOwner(t, uncertain, connection.Connection)
	native := *f.nativeFixture
	native.pool = uncertain.pool
	withFault := *f
	withFault.nativeFixture = &native
	coordinator, plan := connectionRetirementCommand(t, &withFault, p)
	result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err == nil || result.Outcome != identity.CommitOutcomeUnknown || !fault.hit.Load() || p.result.Version != 2 {
		t.Fatal("actual retirement COMMIT reply was not lost as unknown", result.Outcome, err, p.applyErr, p.finalErr)
	}
	p.result = SSOProviderDeletionConnectionRetirementResult{}
	recovered, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Feature == nil || recovered.Feature.BeforeVersion != 1 || recovered.Feature.AfterVersion != 2 || p.applyCalls != 1 {
		t.Fatal("native journal did not recover exact original retirement after lost COMMIT", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: connection.Bearer}); err == nil || out.Status != 0 {
		t.Fatal("unknown reply preserved old connection credential authority")
	}
}

func TestSSOProviderConnectionRetirementNativeCompetingCommandsHaveOneSuccessor(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "retirement-provider", "retirement-competition"))
	if err != nil {
		t.Fatal(err)
	}
	owners := [2]*connectionRetirementWorkOwner{connectionRetirementOwner(t, service, connection.Connection), connectionRetirementOwner(t, service, connection.Connection)}
	var coordinators [2]*kernel.Coordinator
	var plans [2]kernel.CommandPlan
	for i, owner := range owners {
		coordinators[i], plans[i] = connectionRetirementCommand(t, f, owner)
	}
	var results [2]identity.CommandResult
	var failures [2]error
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range owners {
		group.Go(func() {
			<-start
			results[i], failures[i] = executeDirectorySourceWork(f.ctx, coordinators[i], owners[i].command, plans[i])
		})
	}
	close(start)
	group.Wait()
	committed := 0
	for i, result := range results {
		if result.Outcome == identity.CommitOutcomeCommitted {
			committed++
			if failures[i] != nil || result.Feature == nil || result.Feature.AfterVersion != 2 {
				t.Fatal("winning command lost its original successor", failures[i])
			}
		} else if failures[i] == nil {
			t.Fatal("competing retirement silently succeeded without its own original proof")
		}
	}
	var version string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text FROM scim.connections WHERE connection_id=$1 AND state='revoked'`, string(connection.Connection.Scope().ProviderConnectionID)).Scan(&version); err != nil || committed != 1 || version != "2" {
		t.Fatal("competing originals did not produce exactly one retired successor", committed, version, err)
	}
}
