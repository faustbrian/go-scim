package scimpostgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// The organization deletion consumers of the SCIM schema, by their IDs in an
// organization deletion manifest.
const (
	// OrganizationDeletionSCIMConsumerID settles once every SCIM connection of
	// the organization is deleted.
	OrganizationDeletionSCIMConsumerID = "scim"
	// OrganizationDeletionOrganizationConsumerID settles once the organization
	// mappings of every managed connection of the organization are disposed:
	// its connection deletion recorded the organization acknowledgement, or
	// the connection is deleted.
	OrganizationDeletionOrganizationConsumerID = "scim/organization"
)

// OrganizationDeletionScope names one admitted organization deletion and the
// lifecycle event its acknowledgement must cite.
type OrganizationDeletionScope struct {
	TenantID        identity.TenantID
	OrganizationID  string
	CascadeID       identity.CascadeID
	Generation      uint64
	ContractVersion uint32
	EventProfile    identity.LifecycleEventProfileV1
	EventID         string
}

// OrganizationDeletionResult reports one observation. Pending names, in
// order, at most the configured limit of the organization's connections that
// still block this consumer; Acknowledgement is valid only when none does.
type OrganizationDeletionResult struct {
	Pending         []string
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// OrganizationDeletionConfig is trusted composition input. Consumer is one of
// the two consumer IDs. Managed reports whether the graph composes managed
// SCIM connections, whose storage must then exist; installed managed storage
// is observed either way. Limit (1..1000) bounds the named pending
// connections; EvidenceKey seals the acknowledgements.
type OrganizationDeletionConfig struct {
	Consumer    string
	Managed     bool
	EvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	Limit       int
}

// OrganizationDeletionConsumer observes the SCIM connection deletions of a
// deleted organization and acknowledges the deletion once they settle. It
// never starts or advances a connection deletion: the connection deletion
// cascade owns that, with its external provider cleanup. That cascade
// admits only an active organization, so an organization's SCIM connections
// must be deleted before it is archived, or they keep this consumer pending.
// It reads inside the caller's transaction, which must also record the
// acknowledgement with the organization owner. It owns no goroutine.
type OrganizationDeletionConsumer struct {
	pool   *database.Pool
	config OrganizationDeletionConfig
	now    func() time.Time
}

// NewOrganizationDeletionConsumer validates its configuration and verifies
// the SCIM connection storage it reads. A missing table is a broken
// deployment refused as unavailable.
func NewOrganizationDeletionConsumer(ctx context.Context, pool *database.Pool, c OrganizationDeletionConfig) (*OrganizationDeletionConsumer, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || c.Consumer != OrganizationDeletionSCIMConsumerID && c.Consumer != OrganizationDeletionOrganizationConsumerID ||
		c.EvidenceKey == (identity.LifecycleAcknowledgementEvidenceKey{}) || c.Limit < 1 || c.Limit > 1000 {
		return nil, identity.InvalidInputError{Field: "scim_organization_deletion"}
	}
	consumer := &OrganizationDeletionConsumer{pool: pool, config: c, now: time.Now}
	if _, err := consumer.storage(ctx, pool.Raw()); err != nil {
		return nil, err
	}
	return consumer, nil
}

// organizationDeletionStorageSQL reports whether the connection and
// organization tables exist, then whether the managed connection table and
// the connection deletion organization acknowledgement table exist.
const organizationDeletionStorageSQL = `SELECT pg_catalog.to_regclass('scim.connections') IS NOT NULL AND pg_catalog.to_regclass('organization.organizations') IS NOT NULL,
 pg_catalog.to_regclass('scim.managed_connections') IS NOT NULL,
 pg_catalog.to_regclass('scim.connection_delete_organization_acknowledgements') IS NOT NULL
  AND pg_catalog.to_regclass('scim.connection_delete_cascades') IS NOT NULL`

type organizationDeletionStorage struct{ managed, acknowledged bool }

func (c *OrganizationDeletionConsumer) storage(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (organizationDeletionStorage, error) {
	var base bool
	var got organizationDeletionStorage
	if err := q.QueryRow(ctx, organizationDeletionStorageSQL).Scan(&base, &got.managed, &got.acknowledged); err != nil {
		return got, organizationDeletionError(ctx)
	}
	if !base || c.config.Managed && !got.managed {
		return got, identity.UnavailableError{}
	}
	return got, nil
}

// Apply observes the deleted organization's SCIM connections. The scim
// consumer is blocked by every connection that is not deleted; the
// scim/organization consumer by every managed connection that is neither
// deleted nor carries its connection deletion's organization
// acknowledgement. While any blocks, it returns them, at most Limit, in
// connection order. Otherwise it seals the acknowledgement with the
// organization's credential epoch as checkpoint, read and share-locked from
// the organization owner's table, which must show the organization archived
// or deleted, else it is refused as forbidden: applied when the organization
// ever had such a connection, not-applicable when it never did. The
// installed storage is verified again, so a dropped table fails closed as
// unavailable.
func (c *OrganizationDeletionConsumer) Apply(ctx context.Context, tx pgx.Tx, s OrganizationDeletionScope) (OrganizationDeletionResult, error) {
	if ctx == nil || c == nil || tx == nil || !configuredID(string(s.TenantID)) || !configuredID(s.OrganizationID) || s.Generation == 0 || s.ContractVersion == 0 {
		return OrganizationDeletionResult{}, identity.InvalidInputError{Field: "scim_organization_deletion_scope"}
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return OrganizationDeletionResult{}, identity.InvalidInputError{Field: "scim_organization_deletion_scope"}
	}
	installed, err := c.storage(ctx, tx)
	if err != nil {
		return OrganizationDeletionResult{}, err
	}
	var epoch string
	if err := tx.QueryRow(ctx, `SELECT credential_version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state IN('archived','deleted') FOR SHARE`,
		string(s.TenantID), s.OrganizationID).Scan(&epoch); errors.Is(err, pgx.ErrNoRows) {
		return OrganizationDeletionResult{}, identity.ForbiddenError{}
	} else if err != nil {
		return OrganizationDeletionResult{}, organizationDeletionError(ctx)
	}
	checkpoint, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil || checkpoint < 2 || strconv.FormatUint(checkpoint, 10) != epoch {
		return OrganizationDeletionResult{}, identity.UnavailableError{}
	}
	pendingSQL, heldSQL := c.queries(installed)
	var out OrganizationDeletionResult
	if pendingSQL != "" {
		rows, err := tx.Query(ctx, pendingSQL, string(s.TenantID), s.OrganizationID, c.config.Limit)
		if err != nil {
			return OrganizationDeletionResult{}, organizationDeletionError(ctx)
		}
		for rows.Next() {
			var connection string
			if err := rows.Scan(&connection); err != nil {
				rows.Close()
				return OrganizationDeletionResult{}, organizationDeletionError(ctx)
			}
			out.Pending = append(out.Pending, connection)
		}
		rows.Close()
		if rows.Err() != nil {
			return OrganizationDeletionResult{}, organizationDeletionError(ctx)
		}
		if len(out.Pending) > 0 {
			return out, nil
		}
	}
	held := false
	if heldSQL != "" {
		if err := tx.QueryRow(ctx, heldSQL, string(s.TenantID), s.OrganizationID).Scan(&held); err != nil {
			return OrganizationDeletionResult{}, organizationDeletionError(ctx)
		}
	}
	status := identity.LifecycleAcknowledgementNotApplicable
	if held {
		status = identity.LifecycleAcknowledgementApplied
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: s.CascadeID, Generation: s.Generation, ConsumerID: c.config.Consumer, ContractVersion: s.ContractVersion,
		EventProfile: s.EventProfile, EventID: s.EventID, EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint,
		Status: status, OccurredAtMicroseconds: c.now().UnixMicro()}, c.config.EvidenceKey)
	if err != nil {
		return OrganizationDeletionResult{}, identity.InvalidInputError{Field: "scim_organization_deletion_acknowledgement"}
	}
	out.Acknowledgement = ack
	return out, nil
}

// queries returns the blocking-connection and held statements of this
// consumer over the installed storage; both are empty when the
// scim/organization consumer finds no managed connection storage.
func (c *OrganizationDeletionConsumer) queries(installed organizationDeletionStorage) (pending, held string) {
	if c.config.Consumer == OrganizationDeletionSCIMConsumerID {
		return `SELECT connection_id FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND state<>'deleted' ORDER BY connection_id LIMIT $3`,
			`SELECT EXISTS(SELECT 1 FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2)`
	}
	if !installed.managed {
		return "", ""
	}
	acknowledged := `false`
	if installed.acknowledged {
		acknowledged = `EXISTS(SELECT 1 FROM scim.connection_delete_cascades d JOIN scim.connection_delete_organization_acknowledgements a USING(cascade_id,generation)
  WHERE d.tenant_id=m.tenant_id AND d.organization_id=m.organization_id AND d.provider_id=m.provider_id AND d.connection_id=m.connection_id)`
	}
	return `SELECT m.connection_id FROM scim.managed_connections m JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND c.state<>'deleted' AND NOT ` + acknowledged + ` ORDER BY m.connection_id LIMIT $3`,
		`SELECT EXISTS(SELECT 1 FROM scim.managed_connections WHERE tenant_id=$1 AND organization_id=$2)`
}

func organizationDeletionError(ctx context.Context) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return identity.UnavailableError{}
}
