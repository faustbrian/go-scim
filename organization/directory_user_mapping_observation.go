package scimorganization

import (
	"fmt"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// DirectoryUserMappingObservation supplies one exact source partition/version,
// source User resource ID and observed local User link. It is detached caller
// input, not proof of freshness, source activity, membership or authorization.
// IDs use DirectoryUserMappingConfig's bounded case-exact grammar.
type DirectoryUserMappingObservation struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	ProviderID     sso.ProviderID
	ConnectionID   string
	MappingVersion uint64
	ResourceID     string
	UserID         identity.UserID
}

// DirectoryUserMappingTarget identifies the configured local User link accepted
// by immutable mapping policy. It is not an admission or withdrawal intent,
// grant, receipt, checkpoint or proof that the User exists or is eligible.
type DirectoryUserMappingTarget struct {
	UserID identity.UserID
}

// SelectDirectoryUserTarget selects a local User only when every source scope
// field, mapping version, resource ID and actual local link agree with this
// mapper's immutable snapshot. The zero mapper and malformed input return
// ErrInvalidMappingInput. Valid but different scope/version, an unconfigured
// resource or a different local link return ErrMappingDenied. Every failure
// returns a zero target; identifiers are never normalized or matched by alias.
//
// Selection is read-only and independent of the admission/withdrawal flags.
// It manufactures no SSO child, action, command or source authority. Callers must
// independently obtain current authorized observations and select any effects.
// There is no IO, mutation or retained caller storage; concurrent calls are safe.
func (m DirectoryUserMapper) SelectDirectoryUserTarget(observation DirectoryUserMappingObservation) (DirectoryUserMappingTarget, error) {
	if m.state == nil || !directoryMappingID(string(observation.TenantID)) || !directoryMappingID(string(observation.OrganizationID)) ||
		!directoryMappingProviderID(observation.ProviderID) || !directoryMappingID(observation.ConnectionID) || observation.MappingVersion == 0 ||
		!directoryMappingID(observation.ResourceID) || !directoryMappingID(string(observation.UserID)) {
		return DirectoryUserMappingTarget{}, ErrInvalidMappingInput
	}
	state := m.state
	if observation.TenantID != state.tenantID || observation.OrganizationID != state.organizationID ||
		observation.ProviderID != state.providerID || observation.ConnectionID != state.connectionID || observation.MappingVersion != state.mappingVersion {
		return DirectoryUserMappingTarget{}, ErrMappingDenied
	}
	userID, mapped := state.members[observation.ResourceID]
	if !mapped || userID != observation.UserID {
		return DirectoryUserMappingTarget{}, ErrMappingDenied
	}
	return DirectoryUserMappingTarget{UserID: userID}, nil
}

func (DirectoryUserMappingObservation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimorganization.DirectoryUserMappingObservation(redacted)"))
}
func (DirectoryUserMappingTarget) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimorganization.DirectoryUserMappingTarget(redacted)"))
}
func (DirectoryUserMappingObservation) LogValue() slog.Value {
	return slog.StringValue("scimorganization.DirectoryUserMappingObservation(redacted)")
}
func (DirectoryUserMappingTarget) LogValue() slog.Value {
	return slog.StringValue("scimorganization.DirectoryUserMappingTarget(redacted)")
}
func (DirectoryUserMappingObservation) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (DirectoryUserMappingObservation) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (DirectoryUserMappingTarget) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (DirectoryUserMappingTarget) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
