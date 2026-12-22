package scimpostgres

import (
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
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{marker}, edge, false); err != nil || !selected {
		t.Fatal("exact ordinary inactive-User withdrawal was not selected", err)
	}
	if selected, err := directoryGroupInactiveUserWithdrawalSelected(nil, edge, false); err != nil || selected {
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
		if selected, err := directoryGroupInactiveUserWithdrawalSelected(fields, edge, false); err == nil || selected {
			t.Fatal("duplicate, malformed, wrong-edge or combined selector acquired the inactive-User profile")
		}
	}
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{marker}, edge, true); err == nil || selected {
		t.Fatal("inactive-User selector acquired a role profile")
	}
	present := edge
	present.Present = true
	if selected, err := directoryGroupInactiveUserWithdrawalSelected([]identity.FeatureField{marker}, present, false); err == nil || selected {
		t.Fatal("inactive-User selector acquired a present-edge grant")
	}
}
