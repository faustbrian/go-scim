package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// Match the existing native directory observation's 128-target budget without
// exposing another public pagination or reconciliation contract.
const maximumManagedReconcileProjectionPage = 128

// Only exact SCIM User Attributes.active is evidence here. Unknown does not
// imply active, identity-wide status, or permission to apply a local transition.
type managedReconcileUserActivity int16

const (
	managedReconcileUserActivityUnknown managedReconcileUserActivity = iota
	managedReconcileUserActive
	managedReconcileUserInactive
)

type managedReconcileProjection struct {
	resourceID      string
	version         scim.Version
	userID          identity.UserID
	deleted         bool
	deletionCommand identity.CommandID
	userActivity    managedReconcileUserActivity
}

type managedReconcileProjectionPage struct {
	resources []managedReconcileProjection
	after     string
}

// readManagedReconcileProjectionPage is an internal data-plane read, not the
// public reconciliation command. Authentication and the existing verified
// administrator/view are borrowed; the detached ConnectionRecord is only a
// selector and cannot authorize a tenant, organization or provider partition.
// Every call rechecks the original native authorities and exact primary record
// before and after the read. Pages are live statement snapshots, not a retained
// snapshot or a renewable source-validity observation. No policy disposition,
// authoritative identity state or Group-to-team linkage is inferred here.
func (s *ManagedConnectionService) readManagedReconcileProjectionPage(ctx context.Context, authentication organization.Authentication, actor managedAdmin, view organization.View, connection scim.ConnectionRecord, kind, after string, limit int) (managedReconcileProjectionPage, error) {
	return s.readManagedReconcileProjectionPageTransport(ctx, authentication, actor, view, connection, kind, after, limit, nil)
}

func (s *ManagedConnectionService) readManagedReconcileProjectionPageTransport(ctx context.Context, authentication organization.Authentication, actor managedAdmin, view organization.View, connection scim.ConnectionRecord, kind, after string, limit int, cookie *managedCookieAuthority) (managedReconcileProjectionPage, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return managedReconcileProjectionPage{}, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return managedReconcileProjectionPage{}, err
	}
	if limit < 1 || limit > maximumManagedReconcileProjectionPage || kind != "User" && kind != "Group" {
		return managedReconcileProjectionPage{}, identity.InvalidInputError{Field: "reconciliation_page"}
	}
	if after != "" {
		if _, err := identity.ParseSubjectID(after); err != nil {
			return managedReconcileProjectionPage{}, identity.InvalidInputError{Field: "reconciliation_after"}
		}
	}
	scope := connection.Scope()
	organizationRecord, member := view.Organization, view.Actor
	if actor.tenant == "" || actor.user == "" || connection.Version() == 0 {
		return managedReconcileProjectionPage{}, identity.ForbiddenError{}
	}
	if scope.TenantID != actor.tenant || scope.OrganizationID != organizationRecord.ID || organizationRecord.TenantID != actor.tenant {
		return managedReconcileProjectionPage{}, identity.ForbiddenError{}
	}
	if member.TenantID != actor.tenant || member.OrganizationID != organizationRecord.ID || member.UserID != actor.user {
		return managedReconcileProjectionPage{}, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	permission := managedReconcilePermission
	if cookie == nil {
		permission = "org:scim-read"
	}
	if err := s.recheckManagedReconcileRead(ctx, authentication, actor, view, cookie, permission); err != nil {
		return managedReconcileProjectionPage{}, err
	}
	if err := s.requireManagedReconcileProjectionConnection(ctx, actor, view, connection); err != nil {
		return managedReconcileProjectionPage{}, err
	}
	query := managedReconcileUserProjectionSQL
	if kind == "Group" {
		query = managedReconcileGroupProjectionSQL
	}
	args := []any{string(actor.tenant), string(organizationRecord.ID), string(scope.ProviderID), string(scope.ProviderConnectionID), after, limit + 1, s.config.Limits.SnapshotBytes}
	rows, err := s.pool.Raw().Query(ctx, query, args...)
	if err != nil {
		return managedReconcileProjectionPage{}, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	page, err := scanManagedReconcileProjectionPage(ctx, rows, kind, after, limit, s.config.Limits.SnapshotBytes)
	if err != nil {
		return managedReconcileProjectionPage{}, err
	}
	if err := s.recheckManagedReconcileRead(ctx, authentication, actor, view, cookie, permission); err != nil {
		return managedReconcileProjectionPage{}, err
	}
	if err := s.requireManagedReconcileProjectionConnection(ctx, actor, view, connection); err != nil {
		return managedReconcileProjectionPage{}, err
	}
	return page, nil
}

type managedReconcileProjectionRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

// The scanner consumes and closes either native driver rows or the same
// borrowed Work's rows. No raw resource JSON leaves storage in either path.
func scanManagedReconcileProjectionPage(ctx context.Context, rows managedReconcileProjectionRows, kind, after string, limit, maximumBytes int) (managedReconcileProjectionPage, error) {
	defer rows.Close()
	page := managedReconcileProjectionPage{resources: make([]managedReconcileProjection, 0, limit)}
	last := after
	remainingBytes := int64(maximumBytes)
	for rows.Next() {
		var resource managedReconcileProjection
		var userID, version, deletionCommand string
		var activity int16
		var resourceBytes int64
		// WorkRows deliberately permits only closed primitive destinations;
		// native driver support for named string types does not extend Work.
		if err := rows.Scan(&resource.resourceID, &userID, &version, &resource.deleted, &deletionCommand, &activity, &resourceBytes); err != nil {
			return managedReconcileProjectionPage{}, managedConnectionReadError(ctx, err)
		}
		resource.userID = identity.UserID(userID)
		resource.version = scim.Version(version)
		resource.deletionCommand = identity.CommandID(deletionCommand)
		resource.userActivity = managedReconcileUserActivity(activity)
		switch resource.userActivity {
		case managedReconcileUserActivityUnknown, managedReconcileUserActive, managedReconcileUserInactive:
		default:
			return managedReconcileProjectionPage{}, identity.UnavailableError{}
		}
		if (resource.deleted || kind == "Group") && resource.userActivity != managedReconcileUserActivityUnknown {
			return managedReconcileProjectionPage{}, identity.UnavailableError{}
		}
		if _, err := identity.ParseSubjectID(resource.resourceID); err != nil {
			return managedReconcileProjectionPage{}, identity.UnavailableError{}
		}
		if resource.resourceID <= last {
			return managedReconcileProjectionPage{}, identity.UnavailableError{}
		}
		if resource.deleted {
			if _, err := identity.ParseCommandID(string(resource.deletionCommand)); err != nil || resource.version != "" {
				return managedReconcileProjectionPage{}, identity.UnavailableError{}
			}
		} else if !nativeVersion(resource.version) || resource.deletionCommand != "" {
			return managedReconcileProjectionPage{}, identity.UnavailableError{}
		}
		if kind == "User" && !directoryGroupRoleLocalID(string(resource.userID)) {
			return managedReconcileProjectionPage{}, identity.UnavailableError{}
		}
		if kind == "Group" && resource.userID != "" {
			return managedReconcileProjectionPage{}, identity.UnavailableError{}
		}
		last = resource.resourceID
		if len(page.resources) == limit {
			if page.after != "" {
				return managedReconcileProjectionPage{}, identity.UnavailableError{}
			}
			page.after = page.resources[limit-1].resourceID
			continue
		}
		if resourceBytes < 1 || resourceBytes > remainingBytes {
			return managedReconcileProjectionPage{}, identity.UnavailableError{}
		}
		remainingBytes -= resourceBytes
		page.resources = append(page.resources, resource)
	}
	if err := rows.Err(); err != nil {
		return managedReconcileProjectionPage{}, managedConnectionReadError(ctx, err)
	}
	rows.Close()
	return page, nil
}

func (s *ManagedConnectionService) requireManagedReconcileProjectionConnection(ctx context.Context, actor managedAdmin, view organization.View, expected scim.ConnectionRecord) error {
	// Resolve through the existing tenant/organization-managed primary lookup,
	// not a query whose authority comes from the detached record's raw scope.
	row := s.pool.Raw().QueryRow(ctx, managedConnectionGetSQL, string(actor.tenant), string(view.Organization.ID), string(expected.Scope().ProviderConnectionID))
	current, err := s.scanManagedConnection(row, actor.tenant, view.Organization.ID)
	if err != nil {
		return managedConnectionReadError(ctx, err)
	}
	if current.Scope() != expected.Scope() || current.Version() != expected.Version() {
		return identity.ForbiddenError{}
	}
	return nil
}

// Both tuple endpoints fix the complete partition prefix, including for an
// exhausted or empty partition next to a dense sibling. '~' is above every
// native resource-ID byte. The full primary-key order avoids an offset/sort or
// a post-LIMIT tombstone filter: retained deletions are reconciliation input.
// Native standalone writes allocate Resource.Version independently of command_id
// (preparation.go/store.go); only the bounded scalar Version is projected from
// live JSON, after keyset selection. A 25-character cap detects overlong native
// 24-byte ETags without transferring arbitrary attribute data. Deletes erase the
// payload and expose no ETag, only their separately typed exact command marker.
// Groups deliberately have no local team linkage in this owner's schema.
// As in classifyDirectoryUser, missing active is unknown, while a present value
// must be a boolean in the exact User payload's Attributes object. The lateral
// record decode stays after LIMIT and avoids reparsing the resource for each
// field. Activity value 3 is malformed persisted evidence, rejected by the scan;
// no attribute JSON, fabricated activity, or policy disposition leaves the DB.
const managedReconcileUserProjectionSQL = `SELECT resource_id,user_id,
 CASE WHEN deleted_at IS NULL THEN COALESCE(left(projected."Version",25),'') ELSE '' END,
 deleted_at IS NOT NULL,
 CASE WHEN deleted_at IS NOT NULL AND resource=convert_to('null','UTF8') THEN command_id ELSE '' END,
 CASE WHEN deleted_at IS NOT NULL THEN 0
   WHEN projected."ID" COLLATE "C" IS DISTINCT FROM resource_id OR jsonb_typeof(projected."Attributes") IS DISTINCT FROM 'object' THEN 3
   WHEN NOT (projected."Attributes" ? 'active') THEN 0
   WHEN jsonb_typeof(projected."Attributes"->'active') IS DISTINCT FROM 'boolean' THEN 3
   WHEN (projected."Attributes"->>'active')::boolean THEN 1 ELSE 2 END::smallint,
 octet_length(resource)::bigint
 FROM (
 SELECT tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,resource,command_id,deleted_at
 FROM scim.users
 WHERE (tenant_id,organization_id,provider_id,connection_id,resource_id) > ($1,$2,$3,$4,$5)
   AND (tenant_id,organization_id,provider_id,connection_id,resource_id) < ($1,$2,$3,$4,'~')
 ORDER BY tenant_id,organization_id,provider_id,connection_id,resource_id LIMIT $6
 ) bounded
 CROSS JOIN LATERAL jsonb_to_record(CASE WHEN deleted_at IS NULL AND octet_length(resource)<=$7 THEN convert_from(resource,'UTF8')::jsonb ELSE '{}'::jsonb END)
 AS projected("ID" text,"Version" text,"Attributes" jsonb)
 ORDER BY tenant_id,organization_id,provider_id,connection_id,resource_id`

const managedReconcileGroupProjectionSQL = `SELECT resource_id,''::text AS user_id,
 CASE WHEN deleted_at IS NULL AND octet_length(resource)<=$7 THEN COALESCE(left(convert_from(resource,'UTF8')::jsonb->>'Version',25),'') ELSE '' END,
 deleted_at IS NOT NULL,
 CASE WHEN deleted_at IS NOT NULL AND resource=convert_to('null','UTF8') THEN command_id ELSE '' END,
 0::smallint,octet_length(resource)::bigint
 FROM (
 SELECT tenant_id,organization_id,provider_id,connection_id,resource_id,resource,command_id,deleted_at
 FROM scim.groups
 WHERE (tenant_id,organization_id,provider_id,connection_id,resource_id) > ($1,$2,$3,$4,$5)
   AND (tenant_id,organization_id,provider_id,connection_id,resource_id) < ($1,$2,$3,$4,'~')
 ORDER BY tenant_id,organization_id,provider_id,connection_id,resource_id LIMIT $6
 ) bounded
 ORDER BY tenant_id,organization_id,provider_id,connection_id,resource_id`
