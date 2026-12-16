//go:build integration

package scimpostgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// This zero-effect participant tests the genuine SCIM source fences in the
// native coordinator. SSO separately owns durable page progress and its lanes.
type sourcePassAdvanceFenceOwner struct {
	directorySourcePassEpochOwner
}

func (*sourcePassAdvanceFenceOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.SSODirectorySyncSourcePassAdvanceRegistration().Contributor
}

func (*sourcePassAdvanceFenceOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SSODirectorySyncSourcePassAdvanceRegistration().Operation}
}

func (p *sourcePassAdvanceFenceOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	spec, ok := command.Feature()
	registration := kernel.SSODirectorySyncSourcePassAdvanceRegistration()
	transition := kernel.LifecyclePlan{EventType: "directory_sync.source_pass_advanced.v1", BeforeVersion: 1, AfterVersion: 2}
	if command != p.command || !ok || spec.Operation != registration.Operation || spec.Binding.RecordID != "source-pass-generation" ||
		spec.Binding.UserID != "" || spec.Binding.AnonymousFlowID != "" || plan.Feature == nil || *plan.Feature != registration ||
		plan.SubjectType != "directory_sync_generation" || plan.Lifecycle == nil || *plan.Lifecycle != transition {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *sourcePassAdvanceFenceOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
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
		copyOfOwner := *p
		owner = &copyOfOwner
	}
	fence := p.groups.RequireDirectorySourcePassAdvanceEpoch
	if p.mode == "finish-only Apply entry" {
		fence = p.groups.RequireDirectorySourcePassEpoch
	}
	if err := fence(ctx, w, owner, command, p.observation, p.epoch); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 1, AfterVersion: 2}, nil
}

func (p *sourcePassAdvanceFenceOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	if p.mode == "late native epoch change" {
		// Reuse the native epoch fixture's same-Work fault: the original epoch
		// must fail at the terminal fence and roll this projection back.
		if _, err := w.Exec(ctx, `UPDATE scim.groups SET generation=generation+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(scopeArgs(p.epoch.Scope), p.groupID)...); err != nil {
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
	if p.mode == "finish-only commit entry" {
		return p.groups.RequireDirectorySourcePassEpochAtCommit(ctx, w, p, command, p.observation, p.epoch)
	}
	return p.groups.RequireDirectorySourcePassAdvanceEpochAtCommit(ctx, w, p, command, p.observation, p.epoch)
}

func sourcePassAdvanceFenceCommand(t *testing.T, f *nativeFixture, p *sourcePassAdvanceFenceOwner) (*kernel.Coordinator, kernel.CommandPlan) {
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
	case "missing source commitment":
		fields = fields[1:]
	case "wrong epoch commitment":
		fields[1].Value.Bytes[0] ^= 1
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := p.FeatureOperations()[0]
	actor := f.config.ActorID
	if p.mode == "foreign actor" {
		actor = "other-service"
	}
	binding := identity.CommandBinding{CommandID: commandID, TenantID: f.config.Scope.TenantID, ActorID: actor,
		ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: f.config.PolicyVersion,
		SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, CorrelationID: "source-pass-advance-test", RecordID: "source-pass-generation"}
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
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(actor)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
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

func nativeNonterminalAdvanceFixture(t *testing.T, lane, mode string) (*nativeFixture, *sourcePassAdvanceFenceOwner) {
	t.Helper()
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	createDirectoryObservedUser(t, f, "AdvanceOriginalUser")
	firstGroup := createDirectoryInventoryGroup(t, f, groups, "AdvanceOriginalGroup", "")
	createDirectoryInventoryGroup(t, f, groups, "AdvanceSecondGroup", "")
	original, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	var epoch DirectorySourceEpoch
	if lane == "users" {
		page, err := groups.ReadDirectoryUserInventoryPage(f.ctx, original, budget)
		if err != nil || page.Complete || len(page.Users) != 1 || page.Next == (DirectoryUserInventoryPageCursor{}) {
			t.Fatal("fixture did not read an actual nonterminal User page", err)
		}
		epoch = page.Epoch
	} else {
		page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, original, budget)
		if err != nil || page.Complete || len(page.Groups) != 1 || page.Next == (DirectoryGroupInventoryPageCursor{}) {
			t.Fatal("fixture did not read an actual nonterminal Group page", err)
		}
		epoch = page.Epoch
	}
	return f, &sourcePassAdvanceFenceOwner{directorySourcePassEpochOwner: directorySourcePassEpochOwner{
		groups: groups, observation: original, epoch: epoch, mode: mode, groupID: groupID(t, firstGroup)}}
}

func assertSourcePassAdvanceFence(t *testing.T, lane, mode string) {
	t.Helper()
	f, p := nativeNonterminalAdvanceFixture(t, lane, mode)
	coordinator, plan := sourcePassAdvanceFenceCommand(t, f, p)
	wantEpoch := p.epoch.Revision
	if mode == "changed native epoch" {
		createDirectoryObservedUser(t, f, "AdvanceLaterNativeUser")
		wantEpoch++
	}
	if mode == "expired original" {
		bindings, err := p.observation.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		timer := time.NewTimer(time.Until(bindings.ValidUntil) + 10*time.Millisecond)
		defer timer.Stop()
		select {
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-timer.C:
		}
	}
	before := directoryEpochProjectionState(t, f)
	result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if mode == "exact original" {
		registration := kernel.SSODirectorySyncSourcePassAdvanceRegistration()
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != registration.Operation ||
			result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 || result.Binding.RecordID != "source-pass-generation" || result.Binding.UserID != "" || result.Binding.AnonymousFlowID != "" {
			t.Fatal("exact native nonterminal page could not commit zero-effect advancement", err)
		}
		replay, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
		if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || *replay.Feature != *result.Feature || p.applyCalls != 1 || p.finalCalls != 1 {
			t.Fatal("page replay changed the original native receipt or repeated Work", err)
		}
	} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("invalid original source or Work custody advanced the page")
	}
	wantFinalCalls := 0
	if mode == "exact original" || mode == "late native epoch change" || mode == "reconstructed commit command" || mode == "finish-only commit entry" {
		wantFinalCalls = 1
	}
	if p.applyCalls != 1 || p.finalCalls != wantFinalCalls {
		t.Fatal("advance failed before the expected original native callback boundary", p.applyCalls, p.finalCalls)
	}
	if directoryEpochProjectionState(t, f) != before {
		t.Fatal("zero-effect advancement changed native projections or lost terminal rollback")
	}
	requireDirectorySourceEpoch(t, f, p.groups, wantEpoch)
}

func TestDirectorySourcePassAdvanceFencesActualNonterminalUserAndGroupPages(t *testing.T) {
	for _, lane := range []string{"users", "groups"} {
		for _, mode := range []string{"exact original", "changed native epoch", "late native epoch change"} {
			t.Run(lane+"/"+mode, func(t *testing.T) { assertSourcePassAdvanceFence(t, lane, mode) })
		}
	}
}

func TestDirectorySourcePassAdvanceRetainsOriginalWorkAndDeadline(t *testing.T) {
	for _, mode := range []string{"missing source commitment", "wrong epoch commitment", "foreign actor", "foreign owner", "reconstructed command", "reconstructed commit command", "finish-only Apply entry", "finish-only commit entry", "expired original"} {
		t.Run(mode, func(t *testing.T) { assertSourcePassAdvanceFence(t, "users", mode) })
	}
}
