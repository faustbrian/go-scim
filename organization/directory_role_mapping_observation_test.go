package scimorganization_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	scimorganization "github.com/faustbrian/go-scim/organization"
)

func TestDirectoryRoleMappingObservationSelectsExactConfiguredTargets(t *testing.T) {
	config := directoryRoleConfig()
	mapper, err := scimorganization.NewDirectoryRoleMapper(config)
	if err != nil {
		t.Fatal(err)
	}
	before, err := mapper.MapDirectoryRoleDelta(directoryBatch(t))
	if err != nil {
		t.Fatal(err)
	}
	config.Directory.Groups[0].TeamID = "changed-team"
	config.Directory.Members[0].UserID = "changed-user"
	config.Roles[0].RoleID = "changed-role"
	want := scimorganization.DirectoryRoleMappingTarget{TeamID: "Team.A", UserID: "User.A", RoleID: "Role.ReadOnly"}
	got, err := mapper.SelectDirectoryRoleTarget(directoryGroupMappingObservation())
	if err != nil || got != want {
		t.Fatal("observed exact Group/User link lost the immutable explicit role selection", err)
	}
	got.RoleID = "changed-output"
	again, err := mapper.SelectDirectoryRoleTarget(directoryGroupMappingObservation())
	if err != nil || again != want {
		t.Fatal("editing a detached target changed role policy", err)
	}
	if !mapper.MatchesDirectoryRoleSource(directoryRoleScope(), directoryRoleTarget()) {
		t.Fatal("read-only selection changed source matching")
	}
	after, err := mapper.MapDirectoryRoleDelta(directoryBatch(t))
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("read-only selection changed effect mapping", err)
	}
}

func TestDirectoryRoleMappingObservationDeniesForeignScopeAndUnmappedLinks(t *testing.T) {
	mapper, err := scimorganization.NewDirectoryRoleMapper(directoryRoleConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*scimorganization.DirectoryGroupMappingObservation)
	}{
		{"tenant", func(o *scimorganization.DirectoryGroupMappingObservation) { o.TenantID = "other" }},
		{"organization", func(o *scimorganization.DirectoryGroupMappingObservation) { o.OrganizationID = "other" }},
		{"provider", func(o *scimorganization.DirectoryGroupMappingObservation) { o.ProviderID = "other" }},
		{"connection", func(o *scimorganization.DirectoryGroupMappingObservation) { o.ConnectionID = "other" }},
		{"mapping version", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MappingVersion++ }},
		{"group case", func(o *scimorganization.DirectoryGroupMappingObservation) { o.GroupID = "group.A" }},
		{"member case", func(o *scimorganization.DirectoryGroupMappingObservation) { o.MemberID = "member.A" }},
		{"actual local link", func(o *scimorganization.DirectoryGroupMappingObservation) { o.UserID = "other" }},
		{"role-like source", func(o *scimorganization.DirectoryGroupMappingObservation) { o.GroupID = "owner" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			observation := directoryGroupMappingObservation()
			test.edit(&observation)
			got, err := mapper.SelectDirectoryRoleTarget(observation)
			if !errors.Is(err, scimorganization.ErrMappingDenied) || got != (scimorganization.DirectoryRoleMappingTarget{}) {
				t.Fatal("foreign or unconfigured source selected role targets", err)
			}
		})
	}
	for _, observation := range []scimorganization.DirectoryGroupMappingObservation{{}, {GroupID: "invalid group"}} {
		if got, err := mapper.SelectDirectoryRoleTarget(observation); !errors.Is(err, scimorganization.ErrInvalidMappingInput) || got != (scimorganization.DirectoryRoleMappingTarget{}) {
			t.Fatal("malformed observation selected a role", err)
		}
	}
	if got, err := (scimorganization.DirectoryRoleMapper{}).SelectDirectoryRoleTarget(directoryGroupMappingObservation()); !errors.Is(err, scimorganization.ErrInvalidMappingInput) || got != (scimorganization.DirectoryRoleMappingTarget{}) {
		t.Fatal("zero role mapper selected a target", err)
	}
}

func TestDirectoryRoleMappingTargetProtectsImplicitOutput(t *testing.T) {
	target := scimorganization.DirectoryRoleMappingTarget{TeamID: "Team.A", UserID: "User.A", RoleID: "Role.ReadOnly"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(verb, target) != "scimorganization.DirectoryRoleMappingTarget(redacted)" {
			t.Fatal("implicit formatting exposed mapped role identities")
		}
	}
	if wire, err := json.Marshal(target); !errors.Is(err, scimorganization.ErrSensitiveSerialization) || len(wire) != 0 {
		t.Fatal("implicit JSON exposed mapped role identities")
	}
	if wire, err := target.MarshalText(); !errors.Is(err, scimorganization.ErrSensitiveSerialization) || len(wire) != 0 {
		t.Fatal("implicit text exposed mapped role identities")
	}
	if target.LogValue().String() != "scimorganization.DirectoryRoleMappingTarget(redacted)" {
		t.Fatal("implicit structured logging exposed mapped role identities")
	}
}
