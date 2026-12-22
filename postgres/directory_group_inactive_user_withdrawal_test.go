package scimpostgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestDirectoryGroupInactiveUserWithdrawalFieldBindsExactRemovalEdge(t *testing.T) {
	group, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	user, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	edge := DirectoryGroupEdge{GroupID: string(group), UserID: string(user)}
	marker, err := DirectoryGroupInactiveUserWithdrawalField(edge)
	if err != nil || marker.Name != "scim.directory-group-inactive-user-withdrawal" || marker.Value.Kind != identity.FeatureBytes || len(marker.Value.Bytes) != 32 {
		t.Fatal("removal edge did not produce a bounded detached selector", err)
	}
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{marker}, edge, false); err != nil || selected != directoryGroupListedInactiveUserProfile {
		t.Fatal("exact ordinary inactive-User withdrawal was not selected", err)
	}
	if selected, err := directoryGroupInactiveUserWithdrawalSelected(nil, edge, false); err != nil || selected != directoryGroupNoInactiveUserProfile {
		t.Fatal("unselected removal acquired the inactive-User profile", err)
	}
	for _, invalid := range []DirectoryGroupEdge{
		{GroupID: edge.GroupID, UserID: edge.UserID, Present: true},
		{GroupID: "invalid", UserID: edge.UserID},
		{GroupID: edge.GroupID, UserID: "invalid"},
	} {
		if field, err := DirectoryGroupInactiveUserWithdrawalField(invalid); err == nil || field.Name != "" {
			t.Fatal("present or malformed edge acquired an inactive-User selector")
		}
	}
	active, err := DirectoryGroupActiveWithdrawalField(edge)
	if err != nil {
		t.Fatal(err)
	}
	role, err := DirectoryGroupRoleActiveWithdrawalField(edge)
	if err != nil {
		t.Fatal(err)
	}
	wrongKind := marker
	wrongKind.Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "inactive"}
	short := marker
	short.Value.Bytes = short.Value.Bytes[:31]
	changed := marker
	changed.Value.Bytes = append([]byte(nil), marker.Value.Bytes...)
	changed.Value.Bytes[0] ^= 1
	for _, fields := range [][]identity.FeatureField{{marker, marker}, {wrongKind}, {short}, {changed}, {marker, active}, {active, marker}, {marker, role}} {
		if selected, err := directoryGroupInactiveUserWithdrawalSelected(fields, edge, false); err == nil || selected != directoryGroupNoInactiveUserProfile {
			t.Fatal("duplicate, malformed, wrong-edge or combined selector acquired the inactive-User profile")
		}
	}
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{marker}, edge, true); err == nil || selected != directoryGroupNoInactiveUserProfile {
		t.Fatal("ordinary inactive-User selector acquired the role profile")
	}
	roleMarker, err := DirectoryGroupRoleInactiveUserWithdrawalField(edge)
	if err != nil || roleMarker.Name != "scim.directory-group-role-inactive-user-withdrawal" || len(roleMarker.Value.Bytes) != 32 || !bytes.Equal(roleMarker.Value.Bytes, marker.Value.Bytes) {
		t.Fatal("removal edge did not produce the role selector", err)
	}
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{roleMarker}, edge, true); err != nil || selected != directoryGroupListedInactiveUserProfile {
		t.Fatal("exact role inactive-User withdrawal was not selected", err)
	}
	for _, fields := range [][]identity.FeatureField{{roleMarker}, {marker, roleMarker}} {
		if selected, err := directoryGroupInactiveUserWithdrawalSelected(fields, edge, false); err == nil || selected != directoryGroupNoInactiveUserProfile {
			t.Fatal("role or mixed selector acquired the ordinary profile")
		}
	}
	for _, fields := range [][]identity.FeatureField{{roleMarker, roleMarker}, {roleMarker, role}, {roleMarker, active}, {roleMarker, marker}} {
		if selected, err := directoryGroupInactiveUserWithdrawalSelected(fields, edge, true); err == nil || selected != directoryGroupNoInactiveUserProfile {
			t.Fatal("duplicate or combined selector acquired the role inactive-User profile")
		}
	}
	if field, err := DirectoryGroupRoleInactiveUserWithdrawalField(DirectoryGroupEdge{GroupID: edge.GroupID, UserID: edge.UserID, Present: true}); err == nil || field.Name != "" {
		t.Fatal("present edge acquired a role inactive-User selector")
	}
	present := edge
	present.Present = true
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{marker}, present, false); err == nil || selected != directoryGroupNoInactiveUserProfile {
		t.Fatal("inactive-User selector acquired a present-edge grant")
	}
}

func TestDirectoryGroupAbsentInactiveUserWithdrawalFieldBindsExactRemovalEdge(t *testing.T) {
	group, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	user, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	edge := DirectoryGroupEdge{GroupID: string(group), UserID: string(user)}
	marker, err := DirectoryGroupAbsentInactiveUserWithdrawalField(edge)
	if err != nil || marker.Name != "scim.directory-group-absent-inactive-user-withdrawal" || marker.Value.Kind != identity.FeatureBytes || len(marker.Value.Bytes) != 32 {
		t.Fatal("removal edge did not produce a bounded absent-edge selector", err)
	}
	roleMarker, err := DirectoryGroupRoleAbsentInactiveUserWithdrawalField(edge)
	if err != nil || roleMarker.Name != "scim.directory-group-role-absent-inactive-user-withdrawal" || !bytes.Equal(roleMarker.Value.Bytes, marker.Value.Bytes) {
		t.Fatal("removal edge did not produce the role absent-edge selector", err)
	}
	for _, invalid := range []DirectoryGroupEdge{
		{GroupID: edge.GroupID, UserID: edge.UserID, Present: true},
		{GroupID: "invalid", UserID: edge.UserID},
		{GroupID: edge.GroupID, UserID: "invalid"},
	} {
		if field, err := DirectoryGroupAbsentInactiveUserWithdrawalField(invalid); err == nil || field.Name != "" {
			t.Fatal("present or malformed edge acquired an absent-edge selector")
		}
		if field, err := DirectoryGroupRoleAbsentInactiveUserWithdrawalField(invalid); err == nil || field.Name != "" {
			t.Fatal("present or malformed edge acquired a role absent-edge selector")
		}
	}
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{marker}, edge, false); err != nil || selected != directoryGroupAbsentInactiveUserProfile {
		t.Fatal("exact ordinary absent-edge withdrawal was not selected", selected, err)
	}
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{roleMarker}, edge, true); err != nil || selected != directoryGroupAbsentInactiveUserProfile {
		t.Fatal("exact role absent-edge withdrawal was not selected", selected, err)
	}
	listed, err := DirectoryGroupInactiveUserWithdrawalField(edge)
	if err != nil {
		t.Fatal(err)
	}
	roleListed, err := DirectoryGroupRoleInactiveUserWithdrawalField(edge)
	if err != nil {
		t.Fatal(err)
	}
	active, err := DirectoryGroupActiveWithdrawalField(edge)
	if err != nil {
		t.Fatal(err)
	}
	roleActive, err := DirectoryGroupRoleActiveWithdrawalField(edge)
	if err != nil {
		t.Fatal(err)
	}
	wrongKind := marker
	wrongKind.Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "inactive"}
	short := marker
	short.Value.Bytes = short.Value.Bytes[:31]
	changed := marker
	changed.Value.Bytes = append([]byte(nil), marker.Value.Bytes...)
	changed.Value.Bytes[0] ^= 1
	for _, fields := range [][]identity.FeatureField{
		{marker, marker}, {wrongKind}, {short}, {changed},
		{marker, listed}, {listed, marker}, {marker, active}, {active, marker}, {marker, roleActive},
		{roleMarker}, {marker, roleMarker}, {roleListed}, {marker, roleListed},
	} {
		if selected, err := directoryGroupInactiveUserWithdrawalSelected(fields, edge, false); err == nil || selected != directoryGroupNoInactiveUserProfile {
			t.Fatal("duplicate, malformed, combined or role selector acquired the ordinary absent-edge profile")
		}
	}
	for _, fields := range [][]identity.FeatureField{
		{roleMarker, roleMarker}, {roleMarker, roleListed}, {roleListed, roleMarker}, {roleMarker, roleActive}, {roleMarker, active},
		{marker}, {roleMarker, marker}, {listed}, {roleMarker, listed},
	} {
		if selected, err := directoryGroupInactiveUserWithdrawalSelected(fields, edge, true); err == nil || selected != directoryGroupNoInactiveUserProfile {
			t.Fatal("duplicate, combined or ordinary selector acquired the role absent-edge profile")
		}
	}
	present := edge
	present.Present = true
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{marker}, present, false); err == nil || selected != directoryGroupNoInactiveUserProfile {
		t.Fatal("absent-edge selector acquired a present-edge grant")
	}
}
