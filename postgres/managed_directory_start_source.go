package scimpostgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// ManagedDirectoryStartSource is a trusted server-composition selector for
// one managed connection. It holds no bearer and exposes only exact SSO Start
// and pending-deletion checks, not directory data or provisioning authority.
// A reconstructed selector can recover exact SSO history without requiring
// that the original source still be live. Zero is invalid.
type ManagedDirectoryStartSource struct {
	owner *ManagedConnectionService
	scope scim.Scope
}

func (ManagedDirectoryStartSource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.ManagedDirectoryStartSource(redacted)"))
}

func (ManagedDirectoryStartSource) MarshalJSON() ([]byte, error) { return nil, ErrInvalidConfiguration }
func (ManagedDirectoryStartSource) MarshalText() ([]byte, error) { return nil, ErrInvalidConfiguration }

// SelectDirectoryStartSource binds an exact, syntactically valid scope using
// the trusted managed write composition. It performs no IO or admission and
// may select a closed or absent source. Only observation proves live state.
func (s *ManagedConnectionService) SelectDirectoryStartSource(scope scim.Scope) (*ManagedDirectoryStartSource, error) {
	if s == nil || s.writer == nil || s.writer() == nil {
		return nil, ErrInvalidConfiguration
	}
	for _, raw := range [...]string{string(scope.TenantID), string(scope.OrganizationID), scope.ConnectionID} {
		if _, err := identity.ParseSubjectID(raw); err != nil {
			return nil, ErrInvalidConfiguration
		}
	}
	if !boundedASCII(scope.ProviderID, 1, 128) || strings.ContainsAny(scope.ProviderID, "/\\?#") {
		return nil, ErrInvalidConfiguration
	}
	return &ManagedDirectoryStartSource{owner: s, scope: scope}, nil
}

// ObserveDirectorySource reads fresh proof for this exact currently active
// connection. Freshness begins before accessing the managed owner; failures
// cannot deliver an observation. Provisioning and administrator permissions
// are not granted by this method.
func (s *ManagedDirectoryStartSource) ObserveDirectorySource(ctx context.Context, scope scim.Scope) (DirectorySourceObservation, error) {
	if s == nil || s.owner == nil || ctx == nil || ctx.Err() != nil || scope != s.scope {
		return DirectorySourceObservation{}, identity.ForbiddenError{}
	}
	started := time.Now().UTC()
	bounded, cancel := context.WithTimeout(ctx, s.owner.config.MaximumDuration)
	defer cancel()
	native, err := s.load(bounded)
	if err != nil {
		return DirectorySourceObservation{}, err
	}
	observation, err := native.observeDirectorySource(bounded, scope, started)
	if err != nil {
		return DirectorySourceObservation{}, err
	}
	observation.managedStart = s
	return observation, nil
}

// RequireDirectorySyncStartSource runs the same original-source fence for
// SSO Start Apply and final commit. It rejects observations from any other
// selector, never reacquires authority, and requires separately authorized
// SSO Work for the original human administrator.
func (s *ManagedDirectoryStartSource) RequireDirectorySyncStartSource(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, observation DirectorySourceObservation) error {
	if s == nil || observation.managedStart != s || observation.source == nil {
		return identity.ForbiddenError{}
	}
	return observation.source.requireDirectorySyncStartSource(ctx, w, owner, command, observation)
}

const managedDirectoryStartSourceSQL = `SELECT m.mappings,m.deprovision_policy,c.version::text,c.credential_id,c.credential_digest,c.configuration_digest,c.expires_at,clock_timestamp()
 FROM scim.managed_connections m JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.provider_id=$3 AND m.connection_id=$4 AND c.state='active'`

func (s *ManagedDirectoryStartSource) load(ctx context.Context) (*Service, error) {
	owner := s.owner
	var mappingsWire, digest, profile []byte
	var policy, version, credential string
	var expiry, now time.Time
	err := owner.pool.Raw().QueryRow(ctx, managedDirectoryStartSourceSQL, scopeArgs(s.scope)...).
		Scan(&mappingsWire, &policy, &version, &credential, &digest, &profile, &expiry, &now)
	defer clear(digest)
	defer clear(profile)
	if err != nil {
		return nil, managedConnectionReadError(ctx, err)
	}
	generation, parseErr := strconv.ParseUint(version, 10, 64)
	credentialID, credentialErr := identity.ParseSubjectID(credential)
	if parseErr != nil || credentialErr != nil || generation == 0 || policy != managedRemoveMembership ||
		len(digest) != 32 || len(profile) != 32 || !now.Before(expiry) {
		return nil, identity.ForbiddenError{}
	}
	mappings, err := decodeManagedMappings(mappingsWire, owner.config.Limits)
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	scope := scim.ConnectionScope{TenantID: s.scope.TenantID, OrganizationID: s.scope.OrganizationID,
		ProviderID: scim.ProviderID(s.scope.ProviderID), ProviderConnectionID: scim.ConnectionID(s.scope.ConnectionID)}
	native, err := owner.writer().provisionedVersionService(owner.pool, scope, credentialID, [32]byte(digest), expiry, mappings, generation)
	if err != nil || subtle.ConstantTimeCompare(native.profile[:], profile) != 1 {
		return nil, identity.ForbiddenError{}
	}
	native.managed = &managedProvisioning{mappings: sha256.Sum256(mappingsWire)}
	return native, nil
}
