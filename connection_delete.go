package scim

import (
	"math"

	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeleteRequest selects one exact managed connection revision.
// The executor obtains current tenant, organization and actor authority from
// its bound authentication, not from this selector.
type ConnectionDeleteRequest struct {
	ConnectionID    ConnectionID
	ExpectedVersion uint64
}

// Validate checks canonical identity and room for a positive successor version.
// The executor owns current version comparison and any narrower storage bound.
func (r ConnectionDeleteRequest) Validate() error {
	if _, err := ParseConnectionID(string(r.ConnectionID)); err != nil {
		return err
	}
	if r.ExpectedVersion == 0 || r.ExpectedVersion == math.MaxUint64 {
		return failure(400, "invalidValue")
	}
	return nil
}

// ConnectionDeletion describes a deletion cascade after local denial. Pending
// or unknown cleanup never permits the connection to provision again. Treat
// the nested cascade as immutable; clone it at ownership boundaries.
type ConnectionDeletion struct {
	Cascade              organization.LifecycleCascadeResult
	LocalAuthorityDenied bool
}

// ConnectionDeleteResult contains only redacted cascade metadata from the
// owning executor. It contains no bearer, mapping data or recovery authority.
type ConnectionDeleteResult struct {
	Deletion ConnectionDeletion
}

// Validate checks the detached result shape, not current authority, durable
// admission, or consumer closure. A native executor must prove those facts
// before reporting a result, especially Deleted or limited completion.
func (r ConnectionDeleteResult) Validate() error {
	deletion := r.Deletion
	if !deletion.LocalAuthorityDenied || deletion.Cascade.Validate() != nil {
		return failure(400, "invalidValue")
	}
	switch deletion.Cascade.Status {
	case organization.CascadeDeletionPending, organization.CascadeUnknown,
		organization.CascadeCompletedLocalWithExternalLimitation, organization.CascadeDeleted:
	default:
		return failure(400, "invalidValue")
	}
	for _, limitation := range deletion.Cascade.ExternalLimitations {
		// The SCIM deletion consumer set is closed; raw diagnostics and
		// limitations from other lifecycle operations must not cross this seam.
		switch limitation.ConsumerID {
		case "scim", "scim/organization", "sso", "audit":
		default:
			return failure(400, "invalidValue")
		}
		if limitation.Code == organization.CascadeExternalAuthorityNotRestored {
			return failure(400, "invalidValue")
		}
	}
	return nil
}
