//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestDirectorySourcePassChildObservationAfterCommittedPrefixRestoresInitialRoleChain(t *testing.T) {
	f, owner := directoryGroupRoleWorkFixture(t)
	installDirectorySourceEpoch(t, f)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 66})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 67})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 68})
	start, err := owner.groups.PrepareDirectoryUserInventoryStart(f.ctx, owner.observation)
	if err != nil {
		t.Fatal("select real before-first-User custody before any role child", err)
	}
	wire, err := owner.groups.SealDirectoryUserInventoryStart(f.ctx, start)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	originalWire := bytes.Clone(wire)
	defer clear(originalWire)
	owner.recordRoleSuccessor = true
	coordinator, registry := directorySourceWorkCoordinator(t, f, owner)
	var prefix []organizationpg.DirectorySourceCommittedChild
	for i := 0; i < 2; i++ {
		command, plan := directoryRoleSuccessorCommand(t, f, owner, coordinator, registry)
		receipt, err := executeDirectorySourceWork(f.ctx, coordinator, command, plan)
		if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.AuditEventID == "" {
			t.Fatal("commit real configured role child with its native receipt", i, err)
		}
		child, err := organizationpg.NewDirectoryTeamRoleCommittedChild(owner.source, receipt)
		if err != nil {
			t.Fatal(err)
		}
		prefix = append(prefix, child)
		successor, err := owner.groups.AdvanceDirectorySourceAfterRoleCommit(f.ctx, owner.observation, owner.source, receipt)
		if err != nil {
			t.Fatal("authenticate real role successor through existing native owner", err)
		}
		owner.observation = successor
		if i == 0 {
			current, err := f.service.organizations.ObserveDirectoryTeamMembership(f.ctx, owner.source.Scope)
			if err != nil {
				t.Fatal(err)
			}
			owner.input.OrganizationVersion, owner.input.CredentialVersion = current.OrganizationVersion, current.CredentialVersion
			owner.input.MemberVersion, owner.input.MemberAuthorizationVersion = current.MemberVersion, current.MemberAuthorizationVersion
			owner.input.TeamVersion, owner.input.User.Version, owner.input.ExpectedVersion = current.TeamVersion, current.UserVersion, current.Version
			owner.grant, err = organizationpg.NewDirectoryTeamGrantUpdate(owner.input)
			if err != nil {
				t.Fatal(err)
			}
			owner.update, err = organizationpg.NewDirectoryTeamRoleUpdate(owner.grant, owner.source, 1)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	restarted := restartedDirectoryPassOwner(t, f)
	custody, err := restarted.PrepareDirectorySourcePassAdvanceCustody(f.ctx, DirectorySourcePassUserStart, wire)
	if err != nil {
		t.Fatal("restore authenticated initial-selector custody after restart", err)
	}
	before := custody
	prefixBefore := append([]organizationpg.DirectorySourceCommittedChild(nil), prefix...)
	stateBefore := directoryGroupInventoryState(t, f)
	got, err := restarted.RestoreDirectorySourcePassChildObservationAfterCommittedPrefix(f.ctx, custody, start.source.epoch, prefix)
	if err != nil {
		t.Fatal("restore child observation from the complete real role prefix", err)
	}
	want := custody.observation
	want.admission.organization.Version += 2
	if !reflect.DeepEqual(got, want) || got.admission.organization.Version != owner.observation.admission.organization.Version {
		t.Fatal("restart did not change only the original Organization version to the exact committed prefix endpoint")
	}
	if _, err := restarted.ReadDirectorySourceEpoch(f.ctx, got); err != nil {
		t.Fatal("restored role-prefix observation cannot pass the current native read fence", err)
	}
	for _, incomplete := range [][]organizationpg.DirectorySourceCommittedChild{nil, prefix[:1], prefix[1:]} {
		got, err := restarted.RestoreDirectorySourcePassChildObservationAfterCommittedPrefix(f.ctx, custody, start.source.epoch, incomplete)
		if err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
			t.Fatal("incomplete original role prefix returned a usable observation", err)
		}
	}
	wrongEpoch := start.source.epoch
	wrongEpoch.Revision++
	got, err = restarted.RestoreDirectorySourcePassChildObservationAfterCommittedPrefix(f.ctx, custody, wrongEpoch, prefix)
	if err == nil || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
		t.Fatal("wrong selected epoch returned a usable role-prefix observation", err)
	}
	if !reflect.DeepEqual(custody, before) || !reflect.DeepEqual(prefix, prefixBefore) || !bytes.Equal(wire, originalWire) || directoryGroupInventoryState(t, f) != stateBefore {
		t.Fatal("prefix restoration changed original custody, sealed bytes, child evidence or durable state")
	}
	if resealed, err := restarted.RecoverSealedDirectorySourcePassCursor(f.ctx, DirectorySourcePassUserStart, wire, prefix); err == nil || resealed != nil {
		clear(resealed)
		t.Fatal("observation recovery widened the ordinary cursor resealer to initial-selector purpose")
	}
}

func TestDirectorySourcePassChildObservationAfterCommittedPrefixRestoresUserAndDeniesForeignOrExpired(t *testing.T) {
	x := newDirectoryPassSuccessorFixture(t)
	f := x.f
	restarted := restartedDirectoryPassOwner(t, f)
	custody, err := restarted.PrepareDirectorySourcePassAdvanceCustody(f.ctx, DirectorySourcePassUserCursor, x.userWire)
	if err != nil {
		t.Fatal(err)
	}
	before := custody
	wireBefore := bytes.Clone(x.userWire)
	defer clear(wireBefore)
	prefixBefore := append([]organizationpg.DirectorySourceCommittedChild(nil), x.children...)
	got, err := restarted.RestoreDirectorySourcePassChildObservationAfterCommittedPrefix(f.ctx, custody, x.user.Epoch, x.children)
	want := custody.observation
	want.admission.organization.Version++
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("real User-admission prefix did not preserve the original source scope, epochs and cutoff", err)
	}
	if epoch, err := restarted.ReadDirectorySourceEpoch(f.ctx, got); err != nil || epoch != x.user.Epoch {
		t.Fatal("User-prefix observation did not reach the current native owner at the selected epoch", err)
	}
	foreign := newDirectoryPassSuccessorFixture(t)
	expired := custody
	expired.observation.admission.connection.AuthorityReadBeganAt = expired.observation.admission.connection.AuthorityReadBeganAt.Add(-time.Minute)
	expired.observation.admission.connection.AuthorityValidUntil = expired.observation.admission.connection.AuthorityValidUntil.Add(-time.Minute)
	expired.observation.admission.organization.ReadStartedAt = expired.observation.admission.organization.ReadStartedAt.Add(-time.Minute)
	expired.observation.admission.organization.VerifiedAt = expired.observation.admission.organization.VerifiedAt.Add(-time.Minute)
	expired.observation.admission.organization.ValidUntil = expired.observation.admission.organization.ValidUntil.Add(-time.Minute)
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	wrongEpoch := x.user.Epoch
	wrongEpoch.Revision++
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		groups  *GroupsService
		custody DirectorySourcePassAdvanceCustody
		epoch   DirectorySourceEpoch
		prefix  []organizationpg.DirectorySourceCommittedChild
	}{
		{"empty prefix", f.ctx, restarted, custody, x.user.Epoch, nil},
		{"real foreign prefix", f.ctx, restarted, custody, x.user.Epoch, foreign.children},
		{"foreign owner", f.ctx, x.groups, custody, x.user.Epoch, x.children},
		{"zero custody", f.ctx, restarted, DirectorySourcePassAdvanceCustody{}, x.user.Epoch, x.children},
		{"wrong epoch", f.ctx, restarted, custody, wrongEpoch, x.children},
		{"expired original cutoff", f.ctx, restarted, expired, x.user.Epoch, x.children},
		{"cancelled", cancelled, restarted, custody, x.user.Epoch, x.children},
		{"nil context", nil, restarted, custody, x.user.Epoch, x.children},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.groups.RestoreDirectorySourcePassChildObservationAfterCommittedPrefix(tc.ctx, tc.custody, tc.epoch, tc.prefix)
			var denied identity.ForbiddenError
			if !errors.As(err, &denied) || !reflect.DeepEqual(got, DirectorySourceObservation{}) {
				t.Fatal("unproven or expired prefix returned usable source authority", err)
			}
		})
	}
	if !reflect.DeepEqual(custody, before) || !reflect.DeepEqual(x.children, prefixBefore) || !bytes.Equal(x.userWire, wireBefore) {
		t.Fatal("rejected prefix changed original retained custody or committed evidence")
	}
	if again, err := restarted.RestoreDirectorySourcePassChildObservationAfterCommittedPrefix(f.ctx, custody, x.user.Epoch, x.children); err != nil || !reflect.DeepEqual(again, want) {
		t.Fatal("rejections changed the recoverable original User prefix", err)
	}
}
