package scimpostgres

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

// ManagedConnectionGroupRepairConfig selects one original SSO generation and
// one exact mapped Group membership Add batch. It repairs only an absent,
// inactive or stale source contribution for a genuinely present active User
// edge. Contributor must be the generation-bound native SSO owner; a dry-run
// count grants no authority. Construction snapshots Batch without I/O or
// generation admission. The caller retains the borrowed contributor lifetime
// and must not mutate Batch concurrently with construction.
type ManagedConnectionGroupRepairConfig struct {
	GenerationID identity.CommandID
	Batch        sso.DirectoryDeltaBatch
	Contributor  sso.DirectorySyncContributor
}

func (ManagedConnectionGroupRepairConfig) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "scim.postgres.ManagedConnectionGroupRepairConfig(redacted)")
}
func (ManagedConnectionGroupRepairConfig) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidConfiguration
}

type managedReconcileGroupRepairPolicy struct {
	mapping     *managedReconcileGroupPolicy
	original    managedReconcileGroupBatch
	contributor sso.DirectorySyncContributor
	identity    [32]byte
}

func newManagedReconcileGroupRepairPolicy(mapping scimorganization.DirectoryMappingConfig, c ManagedConnectionGroupRepairConfig) (*managedReconcileGroupRepairPolicy, error) {
	g, err := newManagedReconcileGroupPolicy(mapping)
	if err != nil || c.Contributor == nil {
		return nil, ErrInvalidConfiguration
	}
	value := reflect.ValueOf(c.Contributor)
	switch value.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan, reflect.Interface:
		if value.IsNil() {
			return nil, ErrInvalidConfiguration
		}
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128,
		reflect.Array, reflect.String, reflect.Struct, reflect.UnsafePointer:
		// Preserve the previously accepted value-contributor kinds.
	case reflect.Invalid:
		return nil, ErrInvalidConfiguration
	default:
		return nil, ErrInvalidConfiguration
	}
	if _, err := identity.ParseCommandID(string(c.GenerationID)); err != nil {
		return nil, ErrInvalidConfiguration
	}
	batch, err := c.Batch.Snapshot()
	if err != nil || len(batch.Deltas) != 1 {
		return nil, ErrInvalidConfiguration
	}
	edge, err := batch.Deltas[0].GroupMembership()
	o := g.observation
	if err != nil || edge.Action != sso.DirectoryMembershipAdd || edge.GroupID != o.GroupID || edge.MemberID != o.MemberID ||
		batch.TenantID != o.TenantID || batch.OrganizationID != o.OrganizationID || batch.ProviderID != o.ProviderID ||
		batch.ConnectionID != o.ConnectionID || batch.MappingVersion != o.MappingVersion {
		return nil, ErrInvalidConfiguration
	}
	original := managedReconcileGroupBatch{Scope: scim.ConnectionScope{TenantID: o.TenantID, OrganizationID: o.OrganizationID,
		ProviderID: scim.ProviderID(o.ProviderID), ProviderConnectionID: scim.ConnectionID(o.ConnectionID)},
		GenerationID: c.GenerationID, Generation: batch.Generation, Mapping: batch.MappingVersion, Predecessor: batch.PredecessorCheckpoint,
		CommandID: edge.CommandID, Group: edge.GroupID, Member: edge.MemberID, User: o.UserID, Team: organization.ID(g.team)}
	wire, err := json.Marshal(original)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return &managedReconcileGroupRepairPolicy{mapping: g, original: original, contributor: c.Contributor, identity: sha256.Sum256(wire)}, nil
}

func managedReconcileGroupRepairBatch(b managedReconcileGroupBatch) (sso.DirectoryDeltaBatch, error) {
	delta, err := sso.NewDirectoryGroupMembershipDelta(b.CommandID, b.Group, b.Member, sso.DirectoryMembershipAdd)
	if err != nil {
		return sso.DirectoryDeltaBatch{}, err
	}
	batch := sso.DirectoryDeltaBatch{TenantID: b.Scope.TenantID, OrganizationID: b.Scope.OrganizationID,
		ProviderID: sso.ProviderID(b.Scope.ProviderID), ConnectionID: string(b.Scope.ProviderConnectionID),
		Generation: b.Generation, MappingVersion: b.Mapping, PredecessorCheckpoint: b.Predecessor,
		Deltas: []sso.DirectoryDelta{delta}}
	return batch.Snapshot()
}

func (g *managedReconcileGroupRepairPolicy) configuration(base string) string {
	wire, _ := json.Marshal(struct {
		Native, Mapping string
		Batch           [32]byte
	}{base, g.mapping.configuration(base), g.identity})
	digest := sha256.Sum256(wire)
	return "scim-group-source-repair-v1-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// NewManagedConnectionCookieGroupMembershipRepairReconciler selects one mapped
// Group source add/repair through the existing registered SSO service-account
// child. Only Apply, limit one and the initial empty cursor are accepted.
// The protected original binds the mapping, Group/User source, generation,
// batch, child and predecessor; changed inputs cannot reinterpret a retry.
// Unknown outcomes return no success. Retry the original key/selector to recover
// the same child and checkpoint. No scan, Group mutation, local/foreign grant
// overwrite, User withdrawal, new owner, route or background lifetime is selected.
func NewManagedConnectionCookieGroupMembershipRepairReconciler(service *ManagedConnectionService, keys []session.CSRFKey, mapping scimorganization.DirectoryMappingConfig, c ManagedConnectionGroupRepairConfig) (*ManagedConnectionCookieReconciler, error) {
	policy, err := newManagedReconcileGroupRepairPolicy(mapping, c)
	if err != nil {
		return nil, err
	}
	r, err := NewManagedConnectionCookieReconciler(service, keys)
	if err != nil {
		return nil, err
	}
	r.groupRepair = policy
	return r, nil
}
