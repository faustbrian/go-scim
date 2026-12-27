package scimpostgres

import (
	"context"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// ssoOrganizationDeletionAcknowledgedEvent is SSO's acknowledgement event,
// the same for the administrator's acknowledgement and the service actor's.
const ssoOrganizationDeletionAcknowledgedEvent = "sso.directory_sync.scim_deletion_acknowledged.v1"

// Actor returns the organization deletion service actor this cascade runs
// as, the only actor its SSO acknowledgement fence admits.
func (c *OrganizationDeletionConnectionCascade) Actor() identity.ActorID {
	if c == nil {
		return ""
	}
	return c.actor
}

// SSOAcknowledgementFields returns the exact feature fields the SSO owner's
// organization deletion acknowledgement command carries for one connection
// deletion: the pending deletion's scope and the organization deletion it
// belongs to. It performs no IO.
func (c *OrganizationDeletionConnectionCascade) SSOAcknowledgementFields(deletion OrganizationDeletion, scope ConnectionDeletionBulkScope) ([]identity.FeatureField, error) {
	if c == nil || !scope.valid() || deletion.Generation == 0 {
		return nil, identity.ForbiddenError{}
	}
	if _, err := organization.ParseCascadeID(string(deletion.CascadeID)); err != nil {
		return nil, identity.ForbiddenError{}
	}
	return append(scope.featureFields(),
		identity.FeatureField{Name: "organization-deletion.cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(deletion.CascadeID)}},
		identity.FeatureField{Name: "organization-deletion.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: deletion.Generation}}), nil
}

// ObserveSSOAcknowledgement reads, without locks, whether the organization
// owner still has deletion pending for the connection's organization under
// deletion and whether the connection's deletion is still pending at its
// exact scope. A definite refusal is ForbiddenError, before any command.
func (c *OrganizationDeletionConnectionCascade) ObserveSSOAcknowledgement(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionBulkScope) error {
	if _, err := c.SSOAcknowledgementFields(deletion, scope); err != nil {
		return err
	}
	if ctx == nil {
		return ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, c.service.config.MaximumDuration)
	defer cancel()
	if _, err := c.service.organizations.ObserveDeletionPending(ctx, c.deletionQuery(deletion, scope)); err != nil {
		return organizationDeletionFenceError(ctx, err)
	}
	// The connection side too: a settled, superseded or foreign connection
	// deletion is refused here, before any command, not only in the Work.
	rows, err := c.service.pool.Raw().Query(ctx, directorySyncObservePendingDeletionSQL, scope.args()...)
	if err != nil {
		return managedConnectionReadError(ctx, err)
	}
	var admitted bool
	present, err := readSSOFenceRow(rows, &admitted)
	if err != nil {
		return managedConnectionReadError(ctx, err)
	}
	if !present || !admitted {
		return identity.ForbiddenError{}
	}
	return nil
}

// RequirePendingDeletionForSSOAcknowledgement is the SCIM half of the SSO
// owner's organization deletion acknowledgement fence, run first in the SSO
// owner's Work. It admits only the exact service-actor acknowledgement
// command for this cascade's actor, then locks the pending connection
// deletion as the administrator's fence does and reports whether the
// connection has a managed binding, share-locking it when present. It does
// not take the organization fence: the SSO owner calls
// RequireOrganizationDeletionForSSOAcknowledgement last, after its own
// provider locks.
func (c *OrganizationDeletionConnectionCascade) RequirePendingDeletionForSSOAcknowledgement(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, deletion OrganizationDeletion, scope ConnectionDeletionBulkScope,
) (managed bool, err error) {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return false, err
	}
	if _, ok := owner.(kernel.FeatureCommitContributor); !ok {
		return false, identity.ForbiddenError{}
	}
	fields, err := c.SSOAcknowledgementFields(deletion, scope)
	if err != nil {
		return false, err
	}
	binding, registration, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	if err != nil || !present || spec.Binding != binding || registration != kernel.SSOSCIMDeletionOrganizationDeletionRegistration() ||
		spec.Operation != registration.Operation || transition.EventType != ssoOrganizationDeletionAcknowledgedEvent || transition.EventIndex != 0 ||
		transition.BeforeVersion != scope.AggregateVersion || transition.AfterVersion != scope.AggregateVersion ||
		binding.TenantID != scope.Connection.TenantID || binding.RecordID != string(scope.Connection.ProviderConnectionID) ||
		binding.ActorKind != authorization.SubjectServiceAccount || binding.ActorID != c.actor || binding.UserID != "" || binding.AnonymousFlowID != "" ||
		len(spec.Fields) != len(fields) {
		return false, identity.ForbiddenError{}
	}
	for _, expected := range fields {
		found := false
		for _, field := range spec.Fields {
			if field.Name == expected.Name {
				found = reflect.DeepEqual(field.Value, expected.Value)
				break // FeatureCommand rejects duplicate field names.
			}
		}
		if !found {
			return false, identity.ForbiddenError{}
		}
	}
	rows, err := w.Query(ctx, directorySyncPendingDeletionSQL, scope.args()...)
	if err != nil {
		return false, err
	}
	var admitted bool
	present, err = readSSOFenceRow(rows, &admitted)
	if err != nil {
		return false, err
	}
	if !present {
		return false, identity.ForbiddenError{}
	}
	if !admitted {
		return false, identity.UnavailableError{}
	}
	c0 := scope.Connection
	rows, err = w.Query(ctx, ssoAcknowledgementManagedShareSQL, string(c0.TenantID), string(c0.OrganizationID), string(c0.ProviderID), string(c0.ProviderConnectionID))
	if err != nil {
		return false, err
	}
	var one bool
	return readSSOFenceRow(rows, &one)
}

// RequireOrganizationDeletionForSSOAcknowledgement is the organization
// owner's pending deletion fence for the SSO owner's acknowledgement, which
// the SSO owner takes last in its Work, after its provider locks.
func (c *OrganizationDeletionConnectionCascade) RequireOrganizationDeletionForSSOAcknowledgement(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, deletion OrganizationDeletion, scope ConnectionDeletionBulkScope,
) error {
	if _, err := c.SSOAcknowledgementFields(deletion, scope); err != nil {
		return err
	}
	if _, err := c.service.organizations.RequireDeletionPending(ctx, w, owner, c.deletionQuery(deletion, scope)); err != nil {
		return organizationDeletionFenceError(ctx, err)
	}
	return nil
}

func (c *OrganizationDeletionConnectionCascade) deletionQuery(deletion OrganizationDeletion, scope ConnectionDeletionBulkScope) organizationpg.DeletionPendingQuery {
	return organizationpg.DeletionPendingQuery{TenantID: scope.Connection.TenantID, OrganizationID: scope.Connection.OrganizationID,
		CascadeID: deletion.CascadeID, Generation: deletion.Generation}
}

// ssoAcknowledgementManagedShareSQL share-locks the connection's managed
// binding when one exists, the provisioning fence the administrator's
// acknowledgement holds; a bootstrap connection has none.
const ssoAcknowledgementManagedShareSQL = `SELECT true FROM scim.managed_connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 FOR SHARE`

// readSSOFenceRow reports whether rows hold exactly one row, scanning its
// single boolean into value; more than one row is UnavailableError.
func readSSOFenceRow(rows connectionInventoryRows, value *bool) (present bool, err error) {
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	if err := rows.Scan(value); err != nil {
		return false, err
	}
	if rows.Next() {
		return false, identity.UnavailableError{}
	}
	return true, rows.Err()
}
