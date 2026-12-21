package scimpostgres

import (
	"testing"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
)

func TestManagedReconcileGroupMembershipUsesExactMappedSourceAttribution(t *testing.T) {
	config := scimorganization.DirectoryMappingConfig{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", MappingVersion: 7,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: "group", TeamID: "team"}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: "resource", UserID: "member"}}}
	mapper, err := scimorganization.NewDirectoryMapper(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		edit  func(*scimorganization.DirectoryGroupMappingObservation, *organizationpg.DirectoryTeamGrantScope, *DirectoryGroupEdgeState, *organizationpg.DirectoryTeamMembershipObservation)
		want  scimorganization.DirectoryMembershipDriftKind
		local bool
	}{
		{"exact live source", func(*scimorganization.DirectoryGroupMappingObservation, *organizationpg.DirectoryTeamGrantScope, *DirectoryGroupEdgeState, *organizationpg.DirectoryTeamMembershipObservation) {
		}, scimorganization.DirectoryMembershipDriftInSync, false},
		{"changed source edge", func(_ *scimorganization.DirectoryGroupMappingObservation, _ *organizationpg.DirectoryTeamGrantScope, edge *DirectoryGroupEdgeState, _ *organizationpg.DirectoryTeamMembershipObservation) {
			*edge = DirectoryGroupEdgeAbsent
		}, scimorganization.DirectoryMembershipDriftUnexpectedSourceGrant, false},
		{"independent local grant is not source adoption", func(_ *scimorganization.DirectoryGroupMappingObservation, _ *organizationpg.DirectoryTeamGrantScope, _ *DirectoryGroupEdgeState, local *organizationpg.DirectoryTeamMembershipObservation) {
			local.Source = false
			local.Version = 0
			local.Local = true
		}, scimorganization.DirectoryMembershipDriftMissingSourceGrant, true},
		{"local grant preserved alongside changed source", func(_ *scimorganization.DirectoryGroupMappingObservation, _ *organizationpg.DirectoryTeamGrantScope, edge *DirectoryGroupEdgeState, local *organizationpg.DirectoryTeamMembershipObservation) {
			*edge = DirectoryGroupEdgeAbsent
			local.Local = true
		}, scimorganization.DirectoryMembershipDriftUnexpectedSourceGrant, true},
		{"stale mapping version", func(o *scimorganization.DirectoryGroupMappingObservation, _ *organizationpg.DirectoryTeamGrantScope, _ *DirectoryGroupEdgeState, _ *organizationpg.DirectoryTeamMembershipObservation) {
			o.MappingVersion++
		}, scimorganization.DirectoryMembershipDriftConflict, false},
		{"rebound local user", func(o *scimorganization.DirectoryGroupMappingObservation, _ *organizationpg.DirectoryTeamGrantScope, _ *DirectoryGroupEdgeState, _ *organizationpg.DirectoryTeamMembershipObservation) {
			o.UserID = "other"
		}, scimorganization.DirectoryMembershipDriftConflict, false},
		{"foreign team attribution", func(_ *scimorganization.DirectoryGroupMappingObservation, s *organizationpg.DirectoryTeamGrantScope, _ *DirectoryGroupEdgeState, _ *organizationpg.DirectoryTeamMembershipObservation) {
			s.TeamID = "other"
		}, scimorganization.DirectoryMembershipDriftConflict, false},
		{"foreign source group", func(_ *scimorganization.DirectoryGroupMappingObservation, s *organizationpg.DirectoryTeamGrantScope, _ *DirectoryGroupEdgeState, _ *organizationpg.DirectoryTeamMembershipObservation) {
			s.GroupID = "other"
		}, scimorganization.DirectoryMembershipDriftConflict, false},
		{"unproven projection", func(_ *scimorganization.DirectoryGroupMappingObservation, _ *organizationpg.DirectoryTeamGrantScope, edge *DirectoryGroupEdgeState, _ *organizationpg.DirectoryTeamMembershipObservation) {
			*edge = DirectoryGroupEdgeUnproven
		}, scimorganization.DirectoryMembershipDriftConflict, false},
		{"inactive source user", func(_ *scimorganization.DirectoryGroupMappingObservation, _ *organizationpg.DirectoryTeamGrantScope, edge *DirectoryGroupEdgeState, _ *organizationpg.DirectoryTeamMembershipObservation) {
			*edge = DirectoryGroupEdgeInactiveUser
		}, scimorganization.DirectoryMembershipDriftConflict, false},
		{"unobserved native owner", func(_ *scimorganization.DirectoryGroupMappingObservation, _ *organizationpg.DirectoryTeamGrantScope, _ *DirectoryGroupEdgeState, local *organizationpg.DirectoryTeamMembershipObservation) {
			*local = organizationpg.DirectoryTeamMembershipObservation{}
		}, scimorganization.DirectoryMembershipDriftConflict, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			observation := scimorganization.DirectoryGroupMappingObservation{TenantID: config.TenantID, OrganizationID: config.OrganizationID, ProviderID: config.ProviderID, ConnectionID: config.ConnectionID, MappingVersion: config.MappingVersion, GroupID: "group", MemberID: "resource", UserID: "member"}
			source := organizationpg.DirectoryTeamGrantScope{TenantID: config.TenantID, OrganizationID: config.OrganizationID, ProviderID: "provider", ConnectionID: "connection", GroupID: "group", TeamID: "team", UserID: "member"}
			edge := DirectoryGroupEdgePresent
			local := organizationpg.DirectoryTeamMembershipObservation{Source: true, Version: 3, OrganizationVersion: 5, CredentialVersion: 7, MemberVersion: 11, MemberAuthorizationVersion: 13, TeamVersion: 17, UserVersion: 19}
			test.edit(&observation, &source, &edge, &local)
			got, err := classifyManagedReconcileGroupMembership(mapper, observation, source, edge, local)
			if err != nil || got.Kind != test.want || got.LocalGrant != test.local {
				t.Fatal("mapped Group source classification changed attribution or inferred a grant", got, err)
			}
		})
	}
}
