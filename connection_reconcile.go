package scim

import identity "github.com/faustbrian/go-identity"

// ConnectionReconcileMode separates inspection from applying admitted repairs.
// Zero and unrecognized values are invalid; inspection never authorizes apply.
type ConnectionReconcileMode uint8

const (
	// ConnectionReconcileDryRun classifies a bounded plan without applying it.
	ConnectionReconcileDryRun ConnectionReconcileMode = iota + 1
	// ConnectionReconcileApply applies only separately admitted native commands.
	ConnectionReconcileApply
)

// ConnectionReconcileRequest selects one bounded page of connection drift.
// ExpectedVersion is the exact current connection/mapping version, not a
// resource ETag or permission. Limit bounds selected plan items; the executor
// must additionally enforce the effective snapshot byte and resource budgets
// before materializing projections. Cursor is empty initially and otherwise an
// exact opaque continuation issued by that executor, never a caller's resource
// ID, externalId, source generation or authorization assertion.
//
// The native executor derives ownership from current administrator authority
// and requires fresh org:scim-reconcile permission before admission, execution
// and disclosure. It must bind the complete selector, mode and effective plan
// to its existing scoped request-key/command owner. Matching retries recover
// that original command; changed selectors conflict without mutation. A dry-run
// result or cursor must not be promoted into apply authority. Original resource
// versions and source-attributed grants require their own current owner fences;
// this connection version is not a substitute for them.
type ConnectionReconcileRequest struct {
	ConnectionID    ConnectionID
	ExpectedVersion uint64
	Mode            ConnectionReconcileMode
	Cursor          string
	Limit           uint16
}

// Validate checks the storage-neutral selector against effective runtime
// limits without IO, mutation, cursor authentication or authorization. A
// positive version has no successor requirement: reconciliation need not change
// the connection's mapping version. Native owners enforce actual storage bounds
// and bind cursors to their exact scope, version, mode and original plan.
func (r ConnectionReconcileRequest) Validate(limits Limits) error {
	if !limits.valid() || r.ExpectedVersion == 0 || !r.Mode.valid() || r.Limit == 0 ||
		int(r.Limit) > limits.PageMax || int(r.Limit) > limits.SnapshotResources ||
		len(r.Cursor) > limits.StringBytes {
		return failure(400, "invalidValue")
	}
	_, err := ParseConnectionID(string(r.ConnectionID))
	return err
}

func (m ConnectionReconcileMode) valid() bool {
	return m == ConnectionReconcileDryRun || m == ConnectionReconcileApply
}

// ConnectionReconcileCounts classifies distinct selected plan items. Each item
// contributes to at most one counter. Dry-run counts describe proposed actions,
// not completed repairs; apply counts describe only proven committed actions.
// Conflict records a classified item that could not safely select that action.
// In-sync and unresolved items need not contribute to any counter. These counts
// never prove authority over an identity or another source's membership grant.
type ConnectionReconcileCounts struct {
	Create   uint32
	Update   uint32
	Suspend  uint32
	Remove   uint32
	Conflict uint32
}

// ConnectionReconcileResult is a detached, credential-free observation of the
// original bounded command. Scope attributes every count to one exact tenant,
// organization, provider and connection. ConnectionVersion is the selected
// connection/mapping version; it is not a global projection version. Examined
// counts selected plan items, including in-sync or unresolved items.
//
// NextCursor is empty at the end and otherwise selects a distinct next-page
// command. ReconciliationCursor instead identifies an unresolved original
// outcome: repeat the original request and request key unchanged through the
// native executor's recovery, never use it as NextCursor or issue new effects.
// These two continuations are mutually exclusive. Both are bounded redacted
// opaque identifiers with no bearer, PII or permission. Counts and cursors alone
// cannot establish durable admission, atomicity or completion. A canceled or
// unknown native operation must preserve original outcomes rather than report
// unproved success or rollback. The result owns no resources or mutable storage.
type ConnectionReconcileResult struct {
	Scope                ConnectionScope
	ConnectionVersion    uint64
	Mode                 ConnectionReconcileMode
	Examined             uint32
	Counts               ConnectionReconcileCounts
	NextCursor           string
	ReconciliationCursor string
}

// Validate checks the detached result's attribution, classification budget and
// continuation shape against its original selector. It does not authenticate
// the scope, cursor or native receipts, compare current state, or authorize a
// repair. Native owners must prove those facts before returning this result.
func (r ConnectionReconcileResult) Validate(request ConnectionReconcileRequest, limits Limits) error {
	if request.Validate(limits) != nil || r.Scope.ProviderConnectionID != request.ConnectionID ||
		r.ConnectionVersion != request.ExpectedVersion || r.Mode != request.Mode ||
		r.Examined > uint32(request.Limit) {
		return failure(400, "invalidValue")
	}
	for _, id := range [...]string{string(r.Scope.TenantID), string(r.Scope.OrganizationID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return failure(400, "invalidValue")
		}
	}
	provider := string(r.Scope.ProviderID)
	if !boundedConnectionASCII(provider) || !safeID(provider) {
		return failure(400, "invalidValue")
	}
	classified := uint64(r.Counts.Create) + uint64(r.Counts.Update) + uint64(r.Counts.Suspend) +
		uint64(r.Counts.Remove) + uint64(r.Counts.Conflict)
	if classified > uint64(r.Examined) || len(r.NextCursor) > limits.StringBytes ||
		len(r.ReconciliationCursor) > limits.StringBytes ||
		(r.NextCursor != "" && r.ReconciliationCursor != "") {
		return failure(400, "invalidValue")
	}
	return nil
}
