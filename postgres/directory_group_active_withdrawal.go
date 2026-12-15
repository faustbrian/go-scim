package scimpostgres

import (
	"bytes"

	identity "github.com/faustbrian/go-identity"
)

const directoryGroupActiveWithdrawalFieldName = "scim.directory-group-active-withdrawal"

// DirectoryGroupActiveWithdrawalField selects an exact absent-edge ordinary
// Group withdrawal whose User must remain live and explicitly active in native
// Apply and final Work. Present edges and noncanonical IDs return Forbidden.
// Retain the returned detached field in the original command alongside the
// source and edge fields. It grants no authority and performs no IO. It cannot
// select a role withdrawal; use DirectoryGroupRoleActiveWithdrawalField for
// that profile. Omission preserves ordinary removal of inactive/tombstoned Users.
func DirectoryGroupActiveWithdrawalField(edge DirectoryGroupEdge) (identity.FeatureField, error) {
	if edge.Present {
		return identity.FeatureField{}, identity.ForbiddenError{}
	}
	field, err := edge.Field()
	if err != nil {
		return identity.FeatureField{}, err
	}
	field.Name = directoryGroupActiveWithdrawalFieldName
	return field, nil
}

func directoryGroupActiveWithdrawalSelected(fields []identity.FeatureField, edge DirectoryGroupEdge, role bool) (bool, error) {
	foreignName := directoryGroupRoleActiveWithdrawalFieldName
	if role {
		foreignName = directoryGroupActiveWithdrawalFieldName
	}
	for _, field := range fields {
		if field.Name == foreignName {
			return false, identity.ForbiddenError{}
		}
	}
	if role {
		return directoryGroupRoleActiveWithdrawalSelected(fields, edge)
	}
	selected := false
	for _, field := range fields {
		if field.Name != directoryGroupActiveWithdrawalFieldName {
			continue
		}
		if selected {
			return false, identity.ForbiddenError{}
		}
		expected, err := DirectoryGroupActiveWithdrawalField(edge)
		if err != nil || field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, expected.Value.Bytes) {
			return false, identity.ForbiddenError{}
		}
		selected = true
	}
	return selected, nil
}
