package scimorganization

import (
	"fmt"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// DirectoryRoleMappingTarget contains only the explicitly configured team,
// custom role and actual local User link accepted by immutable mapping policy.
// It is not a grant, intent, receipt or proof that these targets remain eligible.
type DirectoryRoleMappingTarget struct {
	TeamID organization.ID
	UserID identity.UserID
	RoleID organization.ID
}

// SelectDirectoryRoleTarget selects the configured custom role without creating
// an SSO effect delta. The observation must satisfy SelectDirectoryGroupTarget's
// exact partition, mapping version, source IDs and actual local User-link checks.
// Zero/malformed input returns ErrInvalidMappingInput; mismatches and unmapped
// links return ErrMappingDenied. Every failure returns a zero target.
//
// Selection proves neither source activity nor current native role authority.
// Callers must obtain authorized observations and separately admit any mutation.
// It performs no IO, writes, command allocation or checkpoint advancement and is
// safe for concurrent calls on the immutable mapper.
func (m DirectoryRoleMapper) SelectDirectoryRoleTarget(observation DirectoryGroupMappingObservation) (DirectoryRoleMappingTarget, error) {
	if m.state == nil {
		return DirectoryRoleMappingTarget{}, ErrInvalidMappingInput
	}
	member, err := m.state.directory.SelectDirectoryGroupTarget(observation)
	if err != nil {
		return DirectoryRoleMappingTarget{}, err
	}
	roleID, configured := m.state.roles[observation.GroupID]
	if !configured {
		return DirectoryRoleMappingTarget{}, ErrMappingDenied
	}
	return DirectoryRoleMappingTarget{TeamID: member.TeamID, UserID: member.UserID, RoleID: roleID}, nil
}

func (DirectoryRoleMappingTarget) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimorganization.DirectoryRoleMappingTarget(redacted)"))
}
func (DirectoryRoleMappingTarget) LogValue() slog.Value {
	return slog.StringValue("scimorganization.DirectoryRoleMappingTarget(redacted)")
}
func (DirectoryRoleMappingTarget) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (DirectoryRoleMappingTarget) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
