package scimpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"

	scim "github.com/faustbrian/go-scim"
)

func TestManagedReconcileUserMembershipSourceRetainsCompleteExactTuple(t *testing.T) {
	connection, projection, attribution := managedReconcileUserClassificationFixture(t, scim.RemoveMembership)
	actor, view := managedReconcileUserClassificationAdmin(connection, attribution.OrganizationVersion)
	source, err := managedReconcileUserMembershipSource(actor, view, connection, projection)
	scope := connection.Scope()
	want := organizationpg.DirectoryMembershipSource{
		TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, UserID: projection.userID,
		ProviderID: organization.ID(scope.ProviderID), ConnectionID: organization.ID(scope.ProviderConnectionID), ResourceID: organization.ID(projection.resourceID),
	}
	if err != nil || source != want {
		t.Fatal("native owner selector lost exact configured source or stored User linkage", err)
	}
	for _, change := range []func(*managedAdmin, *organization.View){
		func(a *managedAdmin, _ *organization.View) { a.tenant = "foreign-tenant" },
		func(a *managedAdmin, _ *organization.View) { a.user = "foreign-actor" },
		func(_ *managedAdmin, v *organization.View) { v.Organization.ID = "foreign-organization" },
		func(_ *managedAdmin, v *organization.View) { v.Organization.TenantID = "foreign-tenant" },
		func(_ *managedAdmin, v *organization.View) { v.Organization.Active = false },
		func(_ *managedAdmin, v *organization.View) { v.Organization.Version = 0 },
		func(_ *managedAdmin, v *organization.View) { v.Actor.OrganizationID = "foreign-organization" },
		func(_ *managedAdmin, v *organization.View) { v.Actor.TenantID = "foreign-tenant" },
		func(_ *managedAdmin, v *organization.View) { v.Actor.UserID = "foreign-actor" },
		func(_ *managedAdmin, v *organization.View) { v.Actor.Active = false },
		func(_ *managedAdmin, v *organization.View) { v.Actor.Version = 0 },
		func(_ *managedAdmin, v *organization.View) { v.Actor.AuthorizationVersion = 0 },
		func(_ *managedAdmin, v *organization.View) { v.Actor.Role = organization.RoleMember },
	} {
		changedActor, changedView := actor, view
		change(&changedActor, &changedView)
		got, err := managedReconcileUserMembershipSource(changedActor, changedView, connection, projection)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || got != (organizationpg.DirectoryMembershipSource{}) {
			t.Fatal("foreign or withdrawn administrator scope selected a source membership")
		}
	}
	projection.userID = ""
	if source, err := managedReconcileUserMembershipSource(actor, view, connection, projection); err == nil || source != (organizationpg.DirectoryMembershipSource{}) {
		t.Fatal("missing immutable native User linkage fell back to the administrator or a role")
	}
}

func TestManagedReconcileUserMembershipObservationErrorsPreserveCancellationAndDenial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, err := range []error{organization.ErrForbidden, organization.ErrConflict, organization.ErrUnavailable} {
		if got := managedReconcileUserObservationError(ctx, err); !errors.Is(got, context.Canceled) {
			t.Fatal("cancellation was replaced by a classified membership or dependency error")
		}
	}
	var forbidden identity.ForbiddenError
	if !errors.As(managedReconcileUserObservationError(context.Background(), organization.ErrForbidden), &forbidden) {
		t.Fatal("owner absence or denial lost its native uniform forbidden result")
	}
	var conflict identity.ConflictError
	if !errors.As(managedReconcileUserObservationError(context.Background(), organization.ErrConflict), &conflict) {
		t.Fatal("owner conflict was mistaken for a usable observation")
	}
	var unavailable identity.UnavailableError
	if !errors.As(managedReconcileUserObservationError(context.Background(), organization.ErrUnavailable), &unavailable) {
		t.Fatal("owner dependency failure did not remain unavailable")
	}
}

func managedReconcileUserClassificationAdmin(connection scim.ConnectionRecord, version uint64) (managedAdmin, organization.View) {
	scope := connection.Scope()
	actor := managedAdmin{tenant: scope.TenantID, user: "current-administrator"}
	view := organization.View{
		Organization: organization.Organization{ID: scope.OrganizationID, TenantID: scope.TenantID, Version: version, Active: true},
		Actor: organization.Member{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, UserID: actor.user,
			Role: organization.RoleAdministrator, Version: 2, AuthorizationVersion: 3, Active: true},
	}
	return actor, view
}

func TestManagedReconcileUserMembershipClassifiesOnlyExactContribution(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*managedReconcileProjection, *organizationpg.DirectoryMembershipAttribution)
		want   managedReconcileUserClassificationKind
	}{
		{"active exact source", func(*managedReconcileProjection, *organizationpg.DirectoryMembershipAttribution) {}, managedReconcileUserMembershipInSync},
		{"active local membership is not adoption", func(_ *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			a.Membership.ContributionVersion, a.Membership.ContributionActive, a.Local = 0, false, true
		}, managedReconcileUserMembershipConflict},
		{"active other source is not exact grant", func(_ *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			a.Membership.ContributionVersion, a.Membership.ContributionActive, a.OtherSource = 0, false, true
		}, managedReconcileUserMembershipConflict},
		{"active retired source is not update authority", func(_ *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			a.Membership.ContributionActive, a.Local = false, true
		}, managedReconcileUserMembershipConflict},
		{"active absent member is not create authority", func(_ *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			a.Membership = organizationpg.DirectoryMembershipObservation{}
		}, managedReconcileUserMembershipConflict},
		{"active removed member", func(_ *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			a.Membership.Member.Active = false
		}, managedReconcileUserMembershipConflict},
		{"unknown activity with exact source", func(p *managedReconcileProjection, _ *organizationpg.DirectoryMembershipAttribution) {
			p.userActivity = managedReconcileUserActivityUnknown
		}, managedReconcileUserMembershipConflict},
		{"unknown activity without source", func(p *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			p.userActivity = managedReconcileUserActivityUnknown
			a.Membership = organizationpg.DirectoryMembershipObservation{}
		}, managedReconcileUserMembershipConflict},
		{"inactive exact source", func(p *managedReconcileProjection, _ *organizationpg.DirectoryMembershipAttribution) {
			p.userActivity = managedReconcileUserInactive
		}, managedReconcileUserMembershipRemove},
		{"inactive exact source with independent other authority", func(p *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			p.userActivity, a.OtherSource, a.Membership.Member.Role = managedReconcileUserInactive, true, organization.RoleAdministrator
		}, managedReconcileUserMembershipRemove},
		{"inactive source of removed member can retire contribution", func(p *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			p.userActivity, a.Membership.Member.Active = managedReconcileUserInactive, false
		}, managedReconcileUserMembershipRemove},
		{"inactive local member is not withdrawn", func(p *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			p.userActivity = managedReconcileUserInactive
			a.Membership.ContributionVersion, a.Membership.ContributionActive, a.Local = 0, false, true
		}, managedReconcileUserMembershipInSync},
		{"inactive retired source", func(p *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			p.userActivity = managedReconcileUserInactive
			a.Membership.ContributionActive, a.Local = false, true
		}, managedReconcileUserMembershipInSync},
		{"inactive absent member", func(p *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			p.userActivity = managedReconcileUserInactive
			a.Membership = organizationpg.DirectoryMembershipObservation{}
		}, managedReconcileUserMembershipInSync},
		{"canonical deletion with exact source", func(p *managedReconcileProjection, _ *organizationpg.DirectoryMembershipAttribution) {
			p.deleted, p.version, p.deletionCommand, p.userActivity = true, "", "AAAAAAAAAAAAAAAAAAAABg", managedReconcileUserActivityUnknown
		}, managedReconcileUserMembershipRemove},
		{"canonical deletion with only other authority", func(p *managedReconcileProjection, a *organizationpg.DirectoryMembershipAttribution) {
			p.deleted, p.version, p.deletionCommand, p.userActivity = true, "", "AAAAAAAAAAAAAAAAAAAABg", managedReconcileUserActivityUnknown
			a.Membership.ContributionVersion, a.Membership.ContributionActive, a.OtherSource = 0, false, true
		}, managedReconcileUserMembershipInSync},
	} {
		t.Run(test.name, func(t *testing.T) {
			connection, projection, attribution := managedReconcileUserClassificationFixture(t, scim.RemoveMembership)
			test.change(&projection, &attribution)
			originalProjection, originalAttribution := projection, attribution
			got, err := classifyManagedReconcileUserMembership(connection, projection, attribution)
			if err != nil || got.kind != test.want || got.localGrant != attribution.Local || got.otherSource != attribution.OtherSource {
				t.Fatal("classification lost exact membership attribution or selected an unwarranted action", err)
			}
			if projection != originalProjection || attribution != originalAttribution {
				t.Fatal("classification mutated detached source evidence")
			}
			examined, counts, err := countManagedReconcileUserClassifications([]managedReconcileUserClassification{got})
			wantCounts := scim.ConnectionReconcileCounts{}
			if test.want == managedReconcileUserMembershipRemove {
				wantCounts.Remove = 1
			}
			if test.want == managedReconcileUserMembershipConflict {
				wantCounts.Conflict = 1
			}
			if err != nil || examined != 1 || counts != wantCounts {
				t.Fatal("membership inspection fabricated create/update/suspend or completed-action counts", err)
			}
		})
	}
}

func TestManagedReconcileUserMembershipRejectsUnprovenOwnerObservations(t *testing.T) {
	for _, change := range []func(*organizationpg.DirectoryMembershipAttribution){
		func(a *organizationpg.DirectoryMembershipAttribution) {
			*a = organizationpg.DirectoryMembershipAttribution{}
		},
		func(a *organizationpg.DirectoryMembershipAttribution) { a.OrganizationVersion = 0 },
		func(a *organizationpg.DirectoryMembershipAttribution) { a.CredentialVersion = 0 },
		func(a *organizationpg.DirectoryMembershipAttribution) { a.Membership.Member.TenantID = "other-tenant" },
		func(a *organizationpg.DirectoryMembershipAttribution) {
			a.Membership.Member.OrganizationID = "other-organization"
		},
		func(a *organizationpg.DirectoryMembershipAttribution) { a.Membership.Member.UserID = "other-user" },
		func(a *organizationpg.DirectoryMembershipAttribution) { a.Membership.Member.Version = 0 },
		func(a *organizationpg.DirectoryMembershipAttribution) { a.Membership.Member.AuthorizationVersion = 0 },
		func(a *organizationpg.DirectoryMembershipAttribution) { a.Membership.Member.Role = "unknown" },
		func(a *organizationpg.DirectoryMembershipAttribution) { a.Membership.ContributionVersion = 0 },
		func(a *organizationpg.DirectoryMembershipAttribution) { a.Local = true },
		func(a *organizationpg.DirectoryMembershipAttribution) {
			a.Membership.Member.Active, a.OtherSource = false, true
		},
		func(a *organizationpg.DirectoryMembershipAttribution) { a.Membership.ContributionActive = false },
	} {
		connection, projection, attribution := managedReconcileUserClassificationFixture(t, scim.RemoveMembership)
		projection.userActivity = managedReconcileUserInactive
		change(&attribution)
		got, err := classifyManagedReconcileUserMembership(connection, projection, attribution)
		if err != nil || got != (managedReconcileUserClassification{kind: managedReconcileUserMembershipConflict}) {
			t.Fatal("incomplete or foreign owner evidence selected an action or leaked attribution", err)
		}
	}
}

func TestManagedReconcileUserMembershipNeverPromotesAnotherDeprovisionPolicy(t *testing.T) {
	for _, policy := range []scim.DeprovisionPolicy{scim.Suspend, scim.DeleteIdentity} {
		connection, projection, attribution := managedReconcileUserClassificationFixture(t, policy)
		projection.userActivity = managedReconcileUserInactive
		got, err := classifyManagedReconcileUserMembership(connection, projection, attribution)
		if err != nil || got != (managedReconcileUserClassification{kind: managedReconcileUserMembershipConflict}) {
			t.Fatal("source membership observation inferred global identity authority", err)
		}
	}
}

func TestManagedReconcileUserMembershipMalformedSelectionReturnsNoClassification(t *testing.T) {
	for _, change := range []func(*managedReconcileProjection){
		func(p *managedReconcileProjection) { p.resourceID = "invalid" },
		func(p *managedReconcileProjection) { p.userID = "" },
		func(p *managedReconcileProjection) { p.version = "" },
		func(p *managedReconcileProjection) { p.deletionCommand = "AAAAAAAAAAAAAAAAAAAABg" },
		func(p *managedReconcileProjection) { p.deleted = true },
		func(p *managedReconcileProjection) { p.userActivity = 255 },
		func(p *managedReconcileProjection) {
			p.deleted, p.version, p.deletionCommand = true, "", "AAAAAAAAAAAAAAAAAAAABg"
		},
		func(p *managedReconcileProjection) {
			p.deleted, p.version, p.userActivity = true, "", managedReconcileUserActivityUnknown
		},
	} {
		connection, projection, attribution := managedReconcileUserClassificationFixture(t, scim.RemoveMembership)
		change(&projection)
		got, err := classifyManagedReconcileUserMembership(connection, projection, attribution)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || got != (managedReconcileUserClassification{}) {
			t.Fatal("malformed selected User returned an actionable classification")
		}
	}
	_, projection, attribution := managedReconcileUserClassificationFixture(t, scim.RemoveMembership)
	if got, err := classifyManagedReconcileUserMembership(scim.ConnectionRecord{}, projection, attribution); err == nil || got != (managedReconcileUserClassification{}) {
		t.Fatal("zero connection admitted a membership classification")
	}
}

func TestManagedReconcileUserClassificationCountsAreBoundedAndExclusive(t *testing.T) {
	classifications := make([]managedReconcileUserClassification, maximumManagedReconcileProjectionPage)
	for i := range classifications {
		classifications[i].kind = managedReconcileUserMembershipRemove
	}
	examined, counts, err := countManagedReconcileUserClassifications(classifications)
	if err != nil || examined != maximumManagedReconcileProjectionPage || counts != (scim.ConnectionReconcileCounts{Remove: maximumManagedReconcileProjectionPage}) {
		t.Fatal("maximum bounded exact membership page lost counts", err)
	}
	for _, invalid := range [][]managedReconcileUserClassification{
		append(classifications, managedReconcileUserClassification{kind: managedReconcileUserMembershipRemove}),
		{{kind: managedReconcileUserMembershipRemove}, {}},
		{{kind: managedReconcileUserMembershipRemove}, {kind: 255}},
	} {
		if examined, counts, err := countManagedReconcileUserClassifications(invalid); err == nil || examined != 0 || counts != (scim.ConnectionReconcileCounts{}) {
			t.Fatal("invalid page returned partial counts or overflowed its examination budget")
		}
	}
	if examined, counts, err := countManagedReconcileUserClassifications(nil); err != nil || examined != 0 || counts != (scim.ConnectionReconcileCounts{}) {
		t.Fatal("empty terminal membership page was not empty", err)
	}
}

func managedReconcileUserClassificationFixture(t *testing.T, policy scim.DeprovisionPolicy) (scim.ConnectionRecord, managedReconcileProjection, organizationpg.DirectoryMembershipAttribution) {
	t.Helper()
	scope := scim.ConnectionScope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg", ProviderID: "selected-provider", ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAAAw"}
	path, err := scim.ParseMappingPath("userName", nil, scim.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	mappings, err := scim.NewMappingSet([]scim.Mapping{{Source: path, Target: "identity.userName", Writable: true}})
	if err != nil {
		t.Fatal(err)
	}
	connection, err := scim.NewConnectionRecord(scope, mappings, policy, 7)
	if err != nil {
		t.Fatal(err)
	}
	projection := managedReconcileProjection{
		resourceID: "AAAAAAAAAAAAAAAAAAAABA", userID: "local-mapped-user", version: `"AAAAAAAAAAAAAAAAAAAABQ"`, userActivity: managedReconcileUserActive,
	}
	attribution := organizationpg.DirectoryMembershipAttribution{
		OrganizationVersion: 11, CredentialVersion: 4,
		Membership: organizationpg.DirectoryMembershipObservation{
			Member:              organization.Member{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, UserID: projection.userID, Role: organization.RoleMember, Version: 3, AuthorizationVersion: 5, Active: true},
			ContributionVersion: 2, ContributionActive: true,
		},
	}
	return connection, projection, attribution
}
