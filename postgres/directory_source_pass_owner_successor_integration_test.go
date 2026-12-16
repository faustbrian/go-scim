//go:build integration

package scimpostgres

import (
	"bytes"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

type directoryPassSuccessorFixture struct {
	f                                 *nativeFixture
	groups                            *GroupsService
	budget                            scim.SnapshotBudget
	user                              DirectoryUserInventoryPage
	group                             DirectoryGroupInventoryPage
	terminal                          DirectoryUserInventoryTerminal
	children                          []organizationpg.DirectorySourceCommittedChild
	userWire, groupWire, terminalWire []byte
	wantUser                          string
	wantGroup                         string
}

func newDirectoryPassSuccessorFixture(t *testing.T) directoryPassSuccessorFixture {
	t.Helper()
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 22})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 23})
	createDirectoryObservedUser(t, f, "PassSuccessorOne")
	createDirectoryObservedUser(t, f, "PassSuccessorTwo")
	createDirectoryInventoryGroup(t, f, groups, "PassSuccessorGroupOne", "")
	createDirectoryInventoryGroup(t, f, groups, "PassSuccessorGroupTwo", "")
	original, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	x := directoryPassSuccessorFixture{f: f, groups: groups, budget: scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}}
	x.user, err = groups.ReadDirectoryUserInventoryPage(f.ctx, original, x.budget)
	if err != nil || len(x.user.Users) != 1 || x.user.Complete {
		t.Fatal("select actual first one-row native User page", err)
	}
	second, err := groups.ContinueDirectoryUserInventoryPage(f.ctx, x.user.Next, x.budget)
	if err != nil || len(second.Users) != 1 {
		t.Fatal("retain exact expected next User", err)
	}
	x.wantUser = second.Users[0].ResourceID
	last, err := groups.ContinueDirectoryUserInventoryPage(f.ctx, second.Next, x.budget)
	if err != nil || !last.Complete {
		t.Fatal("reach real exhausted User page", err)
	}
	x.terminal = last.Terminal
	x.group, err = groups.ReadDirectoryGroupInventoryPage(f.ctx, original, x.budget)
	if err != nil || len(x.group.Groups) != 1 || x.group.Complete {
		t.Fatal("select actual first one-row native Group page", err)
	}
	nextGroup, err := groups.ContinueDirectoryGroupInventoryPage(f.ctx, x.group.Next, x.budget)
	if err != nil || len(nextGroup.Groups) != 1 {
		t.Fatal("retain exact expected next Group", err)
	}
	x.wantGroup = nextGroup.Groups[0].ResourceID
	x.userWire, err = groups.SealDirectoryUserInventoryPageCursor(f.ctx, x.user.Next)
	if err != nil {
		t.Fatal(err)
	}
	x.groupWire, err = groups.SealDirectoryGroupInventoryPageCursor(f.ctx, x.group.Next)
	if err != nil {
		t.Fatal(err)
	}
	x.terminalWire, err = groups.SealDirectoryUserInventoryTerminal(f.ctx, x.terminal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(x.userWire); clear(x.groupWire); clear(x.terminalWire) })
	selected := x.user.Users[0]
	scope := f.config.Scope
	source := organizationpg.DirectoryMembershipSource{TenantID: scope.TenantID, OrganizationID: organization.ID(scope.OrganizationID), UserID: identity.UserID(selected.UserID), ProviderID: organization.ID(scope.ProviderID), ConnectionID: organization.ID(scope.ConnectionID), ResourceID: organization.ID(selected.ResourceID)}
	before, err := f.service.organizations.ObserveDirectoryMembership(f.ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	update, err := organizationpg.NewDirectoryMembershipUpdate(organizationpg.DirectoryMembershipInput{
		Source: source, ActorID: f.config.ActorID, Organization: original.admission.organization,
		MemberVersion: before.Member.Version, MemberAuthorizationVersion: before.Member.AuthorizationVersion,
		ExpectedVersion: before.ContributionVersion, Action: organizationpg.DirectoryMembershipGrant,
		User: identity.User{TenantID: scope.TenantID, ID: source.UserID, Status: identity.StatusActive, Version: 1}, MaximumMembers: 10, MaximumPerUser: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := &directoryMembershipTestOwner{groups: groups, observation: original, update: update, recordSuccessor: true,
		evidence: DirectoryUserMembershipEvidence{ResourceID: selected.ResourceID, Revision: selected.Revision, State: DirectoryMembershipUserActive},
		op:       identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync.apply-user-admission", SchemaID: "sso.directory-user-admission", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
	coordinator, plan := prepareDirectoryMembershipTest(t, f, owner, source.UserID)
	receipt, err := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		t.Fatal("commit genuine selected User admission", err)
	}
	child, err := organizationpg.NewDirectoryMembershipCommittedChild(source, receipt)
	if err != nil {
		t.Fatal(err)
	}
	x.children = []organizationpg.DirectorySourceCommittedChild{child}
	successor, err := groups.AdvanceDirectorySourceAfterUserCommit(f.ctx, original, selected.ResourceID, receipt)
	if err != nil || successor.admission.organization.Version != original.admission.organization.Version+1 {
		t.Fatal("existing native owner did not authenticate the real admission successor", err)
	}
	epoch, err := groups.ReadDirectorySourceEpoch(f.ctx, successor)
	if err != nil || epoch != x.user.Epoch {
		t.Fatal("genuine User admission changed native inventory epoch", err)
	}
	t.Log("genuine selected User admission committed; existing owner authenticated its exact successor; native epoch unchanged")
	return x
}

func restartedDirectoryPassOwner(t *testing.T, f *nativeFixture) *GroupsService {
	t.Helper()
	native, err := NewService(f.pool, f.config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := NewGroupsService(native, 0)
	if err != nil {
		t.Fatal(err)
	}
	return groups
}

func TestDirectorySourcePassOwnerSuccessorContinuesOriginalSealedUserCursor(t *testing.T) {
	x := newDirectoryPassSuccessorFixture(t)
	f := x.f
	restarted := restartedDirectoryPassOwner(t, f)
	if page, err := restarted.ContinueSealedDirectoryUserInventoryPage(f.ctx, x.userWire, x.budget); err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
		t.Fatal("stale original owner version disclosed a next User", err)
	}
	before := directoryGroupInventoryState(t, f)
	originalWire := bytes.Clone(x.userWire)
	retained, err := restarted.RecoverSealedDirectorySourcePassCursor(f.ctx, DirectorySourcePassUserCursor, x.userWire, x.children)
	if err != nil || len(retained) == 0 {
		t.Fatal("recover original authenticated User cursor through exact committed child", err)
	}
	defer clear(retained)
	want := x.user.Next
	want.admission.OrganizationVersion++
	got, err := restarted.openDirectoryUserInventoryPageCursor(f.ctx, retained)
	if err != nil || got != want {
		t.Fatal("recovery changed original profile, keyset, epoch, credential, policy or admission times instead of only OrganizationVersion", err)
	}
	page, err := restarted.ContinueSealedDirectoryUserInventoryPage(f.ctx, retained, x.budget)
	if err != nil || len(page.Users) != 1 || page.Users[0].ResourceID != x.wantUser || page.Epoch != x.user.Epoch || page.Next.admission != want.admission {
		t.Fatal("restart did not resume the exact next row under the unrenewed cutoff", err)
	}
	if !bytes.Equal(x.userWire, originalWire) || directoryGroupInventoryState(t, f) != before {
		t.Fatal("recovery mutated original sealed bytes or durable owner state")
	}
	clear(originalWire)
}

func TestDirectorySourcePassOwnerSuccessorPreservesGroupAndTerminalDiscriminants(t *testing.T) {
	x := newDirectoryPassSuccessorFixture(t)
	f := x.f
	restarted := restartedDirectoryPassOwner(t, f)
	before := directoryGroupInventoryState(t, f)
	groupWire, err := restarted.RecoverSealedDirectorySourcePassCursor(f.ctx, DirectorySourcePassGroupCursor, x.groupWire, x.children)
	if err != nil || len(groupWire) == 0 {
		t.Fatal("recover genuine Group successor under exact User child", err)
	}
	defer clear(groupWire)
	want := x.group.Next
	want.source.admission.OrganizationVersion++
	group, err := restarted.openDirectoryGroupInventoryPageCursor(f.ctx, groupWire)
	if err != nil || group != want {
		t.Fatal("Group recovery changed more than original OrganizationVersion", err)
	}
	page, err := restarted.ContinueSealedDirectoryGroupInventoryPage(f.ctx, groupWire, x.budget)
	if err != nil || len(page.Groups) != 1 || page.Groups[0].ResourceID != x.wantGroup || page.Epoch != x.group.Epoch {
		t.Fatal("Group recovery restarted or renewed original traversal", err)
	}
	terminalWire, err := restarted.RecoverSealedDirectorySourcePassCursor(f.ctx, DirectorySourcePassUserTerminal, x.terminalWire, x.children)
	if err != nil || len(terminalWire) == 0 {
		t.Fatal("recover separate actual terminal custody for finish", err)
	}
	defer clear(terminalWire)
	wantTerminal := x.terminal
	wantTerminal.source.admission.OrganizationVersion++
	terminal, err := restarted.openDirectoryUserInventoryTerminal(f.ctx, terminalWire)
	if err != nil || terminal != wantTerminal {
		t.Fatal("terminal recovery changed original epoch, empty keyset or times", err)
	}
	if _, err := restarted.PrepareDirectorySourcePassFinishCustody(f.ctx, terminalWire); err != nil {
		t.Fatal("recovered actual terminal cannot prepare finish custody", err)
	}
	firstGroup, err := restarted.ContinueSealedDirectoryUserInventoryToGroups(f.ctx, terminalWire, x.budget)
	if err != nil || len(firstGroup.Groups) != 1 || firstGroup.Groups[0].ResourceID != x.group.Groups[0].ResourceID || firstGroup.Epoch != x.group.Epoch {
		t.Fatal("terminal recovery lost original first Group selection", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("Group or terminal recovery wrote durable state")
	}
}

func TestDirectorySourcePassOwnerSuccessorRejectsWrongPurposeAndNativeDrift(t *testing.T) {
	x := newDirectoryPassSuccessorFixture(t)
	f := x.f
	restarted := restartedDirectoryPassOwner(t, f)
	before := directoryGroupInventoryState(t, f)
	for _, tc := range []struct {
		name     string
		kind     DirectorySourcePassCursorKind
		wire     []byte
		children []organizationpg.DirectorySourceCommittedChild
	}{
		{"zero kind", 0, x.userWire, x.children},
		{"Group bytes as User", DirectorySourcePassUserCursor, x.groupWire, x.children},
		{"User bytes as Group", DirectorySourcePassGroupCursor, x.userWire, x.children},
		{"ordinary User as terminal", DirectorySourcePassUserTerminal, x.userWire, x.children},
		{"terminal as ordinary User", DirectorySourcePassUserCursor, x.terminalWire, x.children},
		{"missing proof", DirectorySourcePassUserCursor, x.userWire, nil},
		{"zero child", DirectorySourcePassUserCursor, x.userWire, []organizationpg.DirectorySourceCommittedChild{{}}},
		{"corrupt retained bytes", DirectorySourcePassUserCursor, []byte("not-an-envelope"), x.children},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := restarted.RecoverSealedDirectorySourcePassCursor(f.ctx, tc.kind, tc.wire, tc.children); err == nil || got != nil {
				t.Fatal("invalid recovery returned usable bytes", err)
			}
		})
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("invalid recovery changed durable state")
	}
	createDirectoryObservedUser(t, f, "PassSuccessorUnrelatedNativeWrite")
	before = directoryGroupInventoryState(t, f)
	for _, tc := range []struct {
		kind DirectorySourcePassCursorKind
		wire []byte
	}{
		{DirectorySourcePassUserCursor, x.userWire}, {DirectorySourcePassGroupCursor, x.groupWire}, {DirectorySourcePassUserTerminal, x.terminalWire},
	} {
		if got, err := restarted.RecoverSealedDirectorySourcePassCursor(f.ctx, tc.kind, tc.wire, x.children); err == nil || got != nil {
			t.Fatal("valid original child laundered an unrelated same-connection native epoch change", err)
		}
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("source drift rejection wrote durable state")
	}
}

func TestDirectorySourcePassOwnerSuccessorRecoversGroupAndSeparateTerminalAfterRealRoleEffect(t *testing.T) {
	f, owner := directoryGroupRoleWorkFixture(t)
	groups := owner.groups
	installDirectorySourceEpoch(t, f)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 66})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 67})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 68})
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	users, err := groups.ReadDirectoryUserInventoryPage(f.ctx, owner.observation, budget)
	if err != nil || len(users.Users) != 1 {
		t.Fatal("select actual role fixture User", err)
	}
	last, err := groups.ContinueDirectoryUserInventoryPage(f.ctx, users.Next, budget)
	if err != nil || !last.Complete {
		t.Fatal("reach genuine pre-role terminal User custody", err)
	}
	terminalWire, err := groups.SealDirectoryUserInventoryTerminal(f.ctx, last.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(terminalWire)
	group, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, owner.observation, budget)
	if err != nil || len(group.Groups) != 1 || group.Complete {
		t.Fatal("select actual pre-role Group page", err)
	}
	groupWire, err := groups.SealDirectoryGroupInventoryPageCursor(f.ctx, group.Next)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(groupWire)
	owner.recordRoleSuccessor = true
	coordinator, registry := directorySourceWorkCoordinator(t, f, owner)
	command, plan := directoryRoleSuccessorCommand(t, f, owner, coordinator, registry)
	receipt, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit genuine Group role effect", err)
	}
	child, err := organizationpg.NewDirectoryTeamRoleCommittedChild(owner.source, receipt)
	if err != nil {
		t.Fatal(err)
	}
	children := []organizationpg.DirectorySourceCommittedChild{child}
	successor, err := groups.AdvanceDirectorySourceAfterRoleCommit(f.ctx, owner.observation, owner.source, receipt)
	if err != nil || successor.admission.organization.Version != owner.observation.admission.organization.Version+1 {
		t.Fatal("existing native owner did not authenticate the real role successor", err)
	}
	epoch, err := groups.ReadDirectorySourceEpoch(f.ctx, successor)
	if err != nil || epoch != group.Epoch {
		t.Fatal("genuine role child changed native inventory epoch", err)
	}
	t.Log("genuine Group role committed; existing owner authenticated its exact successor; native epoch unchanged")
	restarted := restartedDirectoryPassOwner(t, f)
	for _, tc := range []struct {
		kind     DirectorySourcePassCursorKind
		wire     []byte
		original DirectoryUserInventoryPageCursor
	}{
		{DirectorySourcePassGroupCursor, groupWire, group.Next.source},
		{DirectorySourcePassUserTerminal, terminalWire, last.Terminal.source},
	} {
		retained, err := restarted.RecoverSealedDirectorySourcePassCursor(f.ctx, tc.kind, tc.wire, children)
		if err != nil || len(retained) == 0 {
			t.Fatal("exact genuine role effect could not recover separate retained custody", err)
		}
		want := tc.original
		want.admission.OrganizationVersion++
		if tc.kind == DirectorySourcePassGroupCursor {
			got, err := restarted.openDirectoryGroupInventoryPageCursor(f.ctx, retained)
			if err != nil || got.source != want {
				t.Fatal("role recovery renewed Group custody", err)
			}
			page, err := restarted.ContinueSealedDirectoryGroupInventoryPage(f.ctx, retained, budget)
			if err != nil || !page.Complete || len(page.Groups) != 0 || page.Epoch != group.Epoch {
				t.Fatal("role recovery lost exact Group keyset exhaustion", err)
			}
		} else {
			got, err := restarted.openDirectoryUserInventoryTerminal(f.ctx, retained)
			if err != nil || got.source != want {
				t.Fatal("role recovery renewed separate terminal custody", err)
			}
			if _, err := restarted.PrepareDirectorySourcePassFinishCustody(f.ctx, retained); err != nil {
				t.Fatal("role successor terminal cannot prepare finish", err)
			}
		}
		clear(retained)
	}
}
