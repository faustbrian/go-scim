package scimpostgres

import (
	"bytes"

	identity "github.com/faustbrian/go-identity"
)

const directoryGroupInactiveUserWithdrawalFieldName = "scim.directory-group-inactive-user-withdrawal"

// DirectoryGroupInactiveUserWithdrawalField selects an exact ordinary Group
// withdrawal whose direct edge the live Group still lists but whose User is
// live and explicitly active=false, or a retained tombstone. Sources usually
// keep deactivated and deleted Users in their Groups, so the edge alone never
// proves the withdrawal. Pass the removal edge (Present: false); present edges
// and noncanonical IDs return Forbidden. Retain the returned detached field in
// the original command alongside the source and edge fields. It grants no
// authority and performs no IO. It cannot be combined with
// DirectoryGroupActiveWithdrawalField or select a role withdrawal.
func DirectoryGroupInactiveUserWithdrawalField(edge DirectoryGroupEdge) (identity.FeatureField, error) {
	if edge.Present {
		return identity.FeatureField{}, identity.ForbiddenError{}
	}
	field, err := edge.Field()
	if err != nil {
		return identity.FeatureField{}, err
	}
	field.Name = directoryGroupInactiveUserWithdrawalFieldName
	return field, nil
}

func directoryGroupInactiveUserWithdrawalSelected(fields []identity.FeatureField, edge DirectoryGroupEdge, role bool) (bool, error) {
	selected := false
	for _, field := range fields {
		if field.Name != directoryGroupInactiveUserWithdrawalFieldName {
			continue
		}
		if selected || role {
			return false, identity.ForbiddenError{}
		}
		expected, err := DirectoryGroupInactiveUserWithdrawalField(edge)
		if err != nil || field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, expected.Value.Bytes) {
			return false, identity.ForbiddenError{}
		}
		selected = true
	}
	if !selected {
		return false, nil
	}
	for _, field := range fields {
		if field.Name == directoryGroupActiveWithdrawalFieldName || field.Name == directoryGroupRoleActiveWithdrawalFieldName {
			return false, identity.ForbiddenError{}
		}
	}
	return true, nil
}
