package scimpostgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestDirectoryGroupActiveWithdrawalFieldBindsExactAbsentEdge(t *testing.T) {
	group, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	user, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	edge := DirectoryGroupEdge{GroupID: string(group), UserID: string(user)}
	marker, err := DirectoryGroupActiveWithdrawalField(edge)
	if err != nil || marker.Name != "scim.directory-group-active-withdrawal" || marker.Value.Kind != identity.FeatureBytes || len(marker.Value.Bytes) != 32 {
		t.Fatal("absent ordinary edge did not produce bounded detached selector", err)
	}
	if selected, err := directoryGroupActiveWithdrawalSelected([]identity.FeatureField{marker}, edge, false); err != nil || !selected {
		t.Fatal("exact ordinary active withdrawal was not selected", err)
	}
	roleMarker, err := DirectoryGroupRoleActiveWithdrawalField(edge)
	if err != nil {
		t.Fatal(err)
	}
	if selected, err := directoryGroupActiveWithdrawalSelected([]identity.FeatureField{roleMarker}, edge, true); err != nil || !selected {
		t.Fatal("incumbent exact role active withdrawal was not selected", err)
	}
	for _, invalid := range []DirectoryGroupEdge{
		{GroupID: edge.GroupID, UserID: edge.UserID, Present: true},
		{GroupID: "invalid", UserID: edge.UserID},
		{GroupID: edge.GroupID, UserID: "invalid"},
	} {
		if field, err := DirectoryGroupActiveWithdrawalField(invalid); err == nil || field.Name != "" {
			t.Fatal("present or malformed edge acquired an ordinary withdrawal selector")
		}
	}
	wrongKind := marker
	wrongKind.Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "active"}
	short := marker
	short.Value.Bytes = short.Value.Bytes[:31]
	changed := marker
	changed.Value.Bytes = append([]byte(nil), marker.Value.Bytes...)
	changed.Value.Bytes[0] ^= 1
	for _, fields := range [][]identity.FeatureField{{marker, marker}, {wrongKind}, {short}, {changed}, {roleMarker}, {marker, roleMarker}} {
		if selected, err := directoryGroupActiveWithdrawalSelected(fields, edge, false); err == nil || selected {
			t.Fatal("duplicate, malformed, wrong-edge or role selector acquired ordinary profile")
		}
	}
	for _, fields := range [][]identity.FeatureField{{marker}, {marker, roleMarker}} {
		if selected, err := directoryGroupActiveWithdrawalSelected(fields, edge, true); err == nil || selected {
			t.Fatal("ordinary or mixed selectors acquired role profile")
		}
	}
	for _, role := range []bool{false, true} {
		present := edge
		present.Present = true
		if selected, err := directoryGroupActiveWithdrawalSelected([]identity.FeatureField{marker}, present, role); err == nil || selected {
			t.Fatal("ordinary withdrawal selector acquired a present-edge profile")
		}
		if selected, err := directoryGroupActiveWithdrawalSelected(nil, present, role); err != nil || selected {
			t.Fatal("unselected incumbent grant implicitly required active-only withdrawal", err)
		}
	}
}
