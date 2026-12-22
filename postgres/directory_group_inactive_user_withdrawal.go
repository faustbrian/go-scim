package scimpostgres

import (
	"bytes"

	identity "github.com/faustbrian/go-identity"
)

const (
	directoryGroupInactiveUserWithdrawalFieldName           = "scim.directory-group-inactive-user-withdrawal"
	directoryGroupRoleInactiveUserWithdrawalFieldName       = "scim.directory-group-role-inactive-user-withdrawal"
	directoryGroupAbsentInactiveUserWithdrawalFieldName     = "scim.directory-group-absent-inactive-user-withdrawal"
	directoryGroupRoleAbsentInactiveUserWithdrawalFieldName = "scim.directory-group-role-absent-inactive-user-withdrawal"
)

// directoryGroupInactiveUserProfile is the inactive-User withdrawal profile an
// original command selected, if any.
type directoryGroupInactiveUserProfile uint8

const (
	directoryGroupNoInactiveUserProfile directoryGroupInactiveUserProfile = iota
	// directoryGroupListedInactiveUserProfile requires the live Group to still
	// list the inactive or tombstoned User.
	directoryGroupListedInactiveUserProfile
	// directoryGroupAbsentInactiveUserProfile requires the edge to be absent,
	// with the same inactive or tombstoned User.
	directoryGroupAbsentInactiveUserProfile
)

// DirectoryGroupInactiveUserWithdrawalField selects an exact ordinary Group
// withdrawal whose direct edge the live Group still lists but whose User is
// live and explicitly active=false, or a retained tombstone. Sources usually
// keep deactivated and deleted Users in their Groups, so the edge alone never
// proves the withdrawal. Pass the removal edge (Present: false); present edges
// and noncanonical IDs return Forbidden. Retain the returned detached field in
// the original command alongside the source and edge fields. It grants no
// authority and performs no IO. It cannot be combined with an active-User
// selector, another inactive-User selector, or select a role withdrawal; use
// DirectoryGroupRoleInactiveUserWithdrawalField for that profile.
func DirectoryGroupInactiveUserWithdrawalField(edge DirectoryGroupEdge) (identity.FeatureField, error) {
	return directoryGroupInactiveUserWithdrawalField(edge, directoryGroupInactiveUserWithdrawalFieldName)
}

// DirectoryGroupRoleInactiveUserWithdrawalField is the role-bearing
// counterpart of DirectoryGroupInactiveUserWithdrawalField for
// LockDirectoryGroupRole and RequireDirectoryGroupRoleAtCommit. It requires
// the same listed edge and inactive or tombstoned User, and it cannot be
// combined with an active-User selector, another inactive-User selector, or
// select an ordinary withdrawal.
func DirectoryGroupRoleInactiveUserWithdrawalField(edge DirectoryGroupEdge) (identity.FeatureField, error) {
	return directoryGroupInactiveUserWithdrawalField(edge, directoryGroupRoleInactiveUserWithdrawalFieldName)
}

// DirectoryGroupAbsentInactiveUserWithdrawalField selects an exact ordinary
// Group withdrawal whose direct edge is absent (the live Group no longer lists
// the User, or the Group is a retained tombstone) and whose User is live and
// explicitly active=false, or a retained tombstone. Many sources remove a
// deactivated or deleted User from its Groups as well. Pass the removal edge
// (Present: false); present edges and noncanonical IDs return Forbidden.
// Retain the returned detached field in the original command alongside the
// source and edge fields. It grants no authority and performs no IO. It cannot
// be combined with an active-User selector, another inactive-User selector, or
// select a role withdrawal; use DirectoryGroupRoleAbsentInactiveUserWithdrawalField
// for that profile.
func DirectoryGroupAbsentInactiveUserWithdrawalField(edge DirectoryGroupEdge) (identity.FeatureField, error) {
	return directoryGroupInactiveUserWithdrawalField(edge, directoryGroupAbsentInactiveUserWithdrawalFieldName)
}

// DirectoryGroupRoleAbsentInactiveUserWithdrawalField is the role-bearing
// counterpart of DirectoryGroupAbsentInactiveUserWithdrawalField for
// LockDirectoryGroupRole and RequireDirectoryGroupRoleAtCommit. It requires
// the same absent edge and inactive or tombstoned User, and it cannot be
// combined with an active-User selector, another inactive-User selector, or
// select an ordinary withdrawal.
func DirectoryGroupRoleAbsentInactiveUserWithdrawalField(edge DirectoryGroupEdge) (identity.FeatureField, error) {
	return directoryGroupInactiveUserWithdrawalField(edge, directoryGroupRoleAbsentInactiveUserWithdrawalFieldName)
}

func directoryGroupInactiveUserWithdrawalField(edge DirectoryGroupEdge, name string) (identity.FeatureField, error) {
	if edge.Present {
		return identity.FeatureField{}, identity.ForbiddenError{}
	}
	field, err := edge.Field()
	if err != nil {
		return identity.FeatureField{}, err
	}
	field.Name = name
	return field, nil
}

// directoryGroupInactiveUserWithdrawalSelected returns the one inactive-User
// profile the fields select for this path. The other path's markers, more than
// one inactive-User marker, and any active-User marker beside a selection are
// Forbidden.
func directoryGroupInactiveUserWithdrawalSelected(fields []identity.FeatureField, edge DirectoryGroupEdge, role bool) (directoryGroupInactiveUserProfile, error) {
	listed, absent := directoryGroupInactiveUserWithdrawalFieldName, directoryGroupAbsentInactiveUserWithdrawalFieldName
	foreignListed, foreignAbsent := directoryGroupRoleInactiveUserWithdrawalFieldName, directoryGroupRoleAbsentInactiveUserWithdrawalFieldName
	if role {
		listed, absent, foreignListed, foreignAbsent = foreignListed, foreignAbsent, listed, absent
	}
	selected := directoryGroupNoInactiveUserProfile
	for _, field := range fields {
		var profile directoryGroupInactiveUserProfile
		switch field.Name {
		case foreignListed, foreignAbsent:
			return directoryGroupNoInactiveUserProfile, identity.ForbiddenError{}
		case listed:
			profile = directoryGroupListedInactiveUserProfile
		case absent:
			profile = directoryGroupAbsentInactiveUserProfile
		default:
			continue
		}
		if selected != directoryGroupNoInactiveUserProfile {
			return directoryGroupNoInactiveUserProfile, identity.ForbiddenError{}
		}
		expected, err := directoryGroupInactiveUserWithdrawalField(edge, field.Name)
		if err != nil || field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, expected.Value.Bytes) {
			return directoryGroupNoInactiveUserProfile, identity.ForbiddenError{}
		}
		selected = profile
	}
	if selected == directoryGroupNoInactiveUserProfile {
		return selected, nil
	}
	for _, field := range fields {
		if field.Name == directoryGroupActiveWithdrawalFieldName || field.Name == directoryGroupRoleActiveWithdrawalFieldName {
			return directoryGroupNoInactiveUserProfile, identity.ForbiddenError{}
		}
	}
	return selected, nil
}
