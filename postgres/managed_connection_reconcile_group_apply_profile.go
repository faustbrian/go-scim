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

// ManagedConnectionGroupWithdrawalConfig selects one already admitted SSO
// generation and its exact original one-child batch. Contributor must be the
// generation-bound native SSO owner; a mapper or dry-run result is not an
// executor. The caller retains the service/contributor lifetimes. Construction
// snapshots Batch but performs no I/O, authorization, generation admission or
// child execution. Do not mutate Batch concurrently with construction.
type ManagedConnectionGroupWithdrawalConfig struct {
	GenerationID identity.CommandID
	Batch        sso.DirectoryDeltaBatch
	Contributor  sso.DirectorySyncContributor
}

func (ManagedConnectionGroupWithdrawalConfig) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "scim.postgres.ManagedConnectionGroupWithdrawalConfig(redacted)")
}
func (ManagedConnectionGroupWithdrawalConfig) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidConfiguration
}

type managedReconcileGroupBatch struct {
	Scope         scim.ConnectionScope
	GenerationID  identity.CommandID
	Generation    uint64
	Mapping       uint64
	Predecessor   [32]byte
	CommandID     identity.CommandID
	Group, Member string
	User          identity.UserID
	Team          organization.ID
}

func (b managedReconcileGroupBatch) batch() (sso.DirectoryDeltaBatch, error) {
	delta, err := sso.NewDirectoryGroupMembershipDelta(b.CommandID, b.Group, b.Member, sso.DirectoryMembershipRemove)
	if err != nil {
		return sso.DirectoryDeltaBatch{}, err
	}
	batch := sso.DirectoryDeltaBatch{TenantID: b.Scope.TenantID, OrganizationID: b.Scope.OrganizationID,
		ProviderID: sso.ProviderID(b.Scope.ProviderID), ConnectionID: string(b.Scope.ProviderConnectionID),
		Generation: b.Generation, MappingVersion: b.Mapping, PredecessorCheckpoint: b.Predecessor,
		Deltas: []sso.DirectoryDelta{delta}}
	return batch.Snapshot()
}

type managedReconcileGroupApplyPolicy struct {
	mapping     *managedReconcileGroupPolicy
	original    managedReconcileGroupBatch
	contributor sso.DirectorySyncContributor
	identity    [32]byte
}

func newManagedReconcileGroupApplyPolicy(mapping scimorganization.DirectoryMappingConfig, c ManagedConnectionGroupWithdrawalConfig) (*managedReconcileGroupApplyPolicy, error) {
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
	if err != nil || edge.Action != sso.DirectoryMembershipRemove || edge.GroupID != o.GroupID || edge.MemberID != o.MemberID ||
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
	return &managedReconcileGroupApplyPolicy{mapping: g, original: original, contributor: c.Contributor, identity: sha256.Sum256(wire)}, nil
}

func (g *managedReconcileGroupApplyPolicy) configuration(base string) string {
	wire, _ := json.Marshal(struct {
		Native, Mapping string
		Batch           [32]byte
	}{base, g.mapping.configuration(base), g.identity})
	digest := sha256.Sum256(wire)
	return "scim-group-withdrawal-v1-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// NewManagedConnectionCookieGroupMembershipWithdrawalReconciler explicitly
// selects one mapped Group source withdrawal through the existing native SSO
// service-account child. Only Apply, limit one and the initial empty cursor are
// accepted. The exact mapping, generation, batch, child and predecessor join
// the original keyed preparation; changing them cannot reinterpret a retry.
// A committed preparation is not a successful removal. Unknown outcomes return
// no success; retry the same key/selector to recover the original SSO child and
// its checkpoint. No replacement child or authority is allocated.
//
// The original active User must remain linked to the explicit mapping and its
// Group edge must genuinely be absent. SSO independently checks current source,
// generation and grant authority in its registered Work. Only that source
// contribution may retire; local/different-source grants, roles and identities
// remain with their existing owners. No add/update, scan, next-page cursor,
// Group mutation, new HTTP route, pool or background lifetime is selected.
func NewManagedConnectionCookieGroupMembershipWithdrawalReconciler(service *ManagedConnectionService, keys []session.CSRFKey, mapping scimorganization.DirectoryMappingConfig, c ManagedConnectionGroupWithdrawalConfig) (*ManagedConnectionCookieReconciler, error) {
	group, err := newManagedReconcileGroupApplyPolicy(mapping, c)
	if err != nil {
		return nil, err
	}
	r, err := NewManagedConnectionCookieReconciler(service, keys)
	if err != nil {
		return nil, err
	}
	r.groupWithdrawal = group
	return r, nil
}
