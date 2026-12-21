package scimpostgres

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	scimorganization "github.com/faustbrian/go-scim/organization"
)

type managedReconcileGroupPolicy struct {
	mapper      scimorganization.DirectoryMapper
	observation scimorganization.DirectoryGroupMappingObservation
	team        string
	identity    [32]byte
}

// NewManagedConnectionCookieGroupMembershipReconciler explicitly selects the
// existing dry-run owner with one configured direct Group/User-to-team mapping.
// Mapping policy is snapshotted without IO. This first bounded profile accepts
// exactly one configured Group and one member; it does not infer a team, role,
// identity link or mapping from a display name or externalId. Other Groups and
// unsupported source state remain conflicts. The ordinary constructor retains
// its original behavior. Apply remains closed and this constructor mounts no
// HTTP route, creates no grant writer and owns no additional lifetime.
//
// Install the existing directory-team grant and identity/team schemas before
// use. Each observation uses the original authenticated cookie, command Work,
// connection and organization fences. The exact immutable mapping participates
// in original request intent, sealed input and continuation cursor identity;
// a changed mapping cannot reinterpret a retained original or default cursor.
func NewManagedConnectionCookieGroupMembershipReconciler(service *ManagedConnectionService, keys []session.CSRFKey, mapping scimorganization.DirectoryMappingConfig) (*ManagedConnectionCookieReconciler, error) {
	group, err := newManagedReconcileGroupPolicy(mapping)
	if err != nil {
		return nil, err
	}
	r, err := NewManagedConnectionCookieReconciler(service, keys)
	if err != nil {
		return nil, err
	}
	r.group = group
	return r, nil
}

func newManagedReconcileGroupPolicy(c scimorganization.DirectoryMappingConfig) (*managedReconcileGroupPolicy, error) {
	if len(c.Groups) != 1 || len(c.Members) != 1 {
		return nil, ErrInvalidConfiguration
	}
	if _, err := identity.ParseSubjectID(c.Groups[0].GroupID); err != nil {
		return nil, ErrInvalidConfiguration
	}
	if _, err := identity.ParseSubjectID(c.Members[0].MemberID); err != nil {
		return nil, ErrInvalidConfiguration
	}
	mapper, err := scimorganization.NewDirectoryMapper(c)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	o := scimorganization.DirectoryGroupMappingObservation{TenantID: c.TenantID, OrganizationID: c.OrganizationID, ProviderID: c.ProviderID, ConnectionID: c.ConnectionID, MappingVersion: c.MappingVersion, GroupID: c.Groups[0].GroupID, MemberID: c.Members[0].MemberID, UserID: c.Members[0].UserID}
	// This explicit internal identity frame does not export the mapping policy.
	wire, err := json.Marshal(struct {
		Tenant, Organization, Provider, Connection, Group, Member, User, Team string
		MappingVersion                                                        uint64
	}{string(o.TenantID), string(o.OrganizationID), string(o.ProviderID), o.ConnectionID, o.GroupID, o.MemberID, string(o.UserID), string(c.Groups[0].TeamID), o.MappingVersion})
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return &managedReconcileGroupPolicy{mapper: mapper, observation: o, team: string(c.Groups[0].TeamID), identity: sha256.Sum256(wire)}, nil
}

func (g *managedReconcileGroupPolicy) configuration(base string) string {
	wire, _ := json.Marshal(struct {
		Native  string
		Mapping [32]byte
	}{base, g.identity})
	digest := sha256.Sum256(wire)
	return "scim-group-membership-v1-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func (p *managedReconcilePhase) configuration() string {
	base := p.writer.config.Provisioning.ConfigurationID
	if p.group == nil {
		return base
	}
	return p.group.configuration(base)
}
