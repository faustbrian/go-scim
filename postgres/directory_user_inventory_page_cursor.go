package scimpostgres

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// DirectoryUserInventoryPageCursor is opaque native continuation custody, not
// permission or a caller-selected resource ID. Copies retain the exact source
// profile, connection epoch and original admission/deadline. A consumer may keep
// this typed value while reconstructing the identically configured native owner;
// it is not serializable and does not provide durable process-restart custody.
// Zero, expired or changed-source values deny. It owns no resources and is safe
// to copy concurrently. Do not treat it as an SSO checkpoint or repair request.
type DirectoryUserInventoryPageCursor struct {
	profile               [32]byte
	providerDeletionFence bool
	epoch                 DirectorySourceEpoch
	admission             admissionSnapshot
	after                 string
}

func (c DirectoryUserInventoryPageCursor) restore(native *Service) (DirectorySourceObservation, error) {
	var zero DirectorySourceObservation
	if native == nil || native.config == nil || c.profile == ([32]byte{}) || c.profile != native.profile ||
		c.providerDeletionFence != native.fenceSSOProviderDeletion ||
		c.epoch.Scope != native.config().Scope || c.epoch.ConnectionVersion != native.config().ConnectionVersion || c.epoch.Revision == 0 {
		return zero, identity.ForbiddenError{}
	}
	if _, err := identity.ParseSubjectID(c.after); err != nil {
		return zero, identity.ForbiddenError{}
	}
	original, err := native.restoreAdmission(c.admission, time.Now().UTC())
	if err != nil {
		return zero, err
	}
	return DirectorySourceObservation{source: native, admission: original}, nil
}

func (DirectoryUserInventoryPageCursor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryUserInventoryPageCursor(redacted)"))
}

func (DirectoryUserInventoryPageCursor) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (DirectoryUserInventoryPageCursor) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
