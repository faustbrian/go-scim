package scimpostgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// DirectoryUserInventoryStartBinding is a copy of an initial selector's captured
// native inventory epoch and original authority deadline. It grants no source,
// mutation, synchronization or completion authority. Changing the copy cannot
// change the selector or renew its deadline. Diagnostics redact its private
// scope, and implicit serialization is denied.
type DirectoryUserInventoryStartBinding struct {
	Epoch      DirectorySourceEpoch
	ValidUntil time.Time
}

// DirectoryUserInventoryStartBinding returns the original metadata retained by
// start without database access, decryption or authority capture. It validates
// the selector against the identically configured owner and original deadline;
// zero, foreign, malformed or expired selectors and invalid contexts return
// Forbidden with a zero result. This is not a current inventory observation or
// permission to read a page. Copies own no resources and may be used concurrently.
func (s *GroupsService) DirectoryUserInventoryStartBinding(ctx context.Context, start DirectoryUserInventoryStart) (DirectoryUserInventoryStartBinding, error) {
	var zero DirectoryUserInventoryStartBinding
	if s == nil || s.native == nil || ctx == nil || ctx.Err() != nil {
		return zero, identity.ForbiddenError{}
	}
	if _, err := start.restore(s.native); err != nil {
		return zero, err
	}
	return DirectoryUserInventoryStartBinding{
		Epoch: start.source.epoch, ValidUntil: start.source.admission.ValidUntil,
	}, nil
}

// Format keeps private source metadata out of diagnostics.
func (DirectoryUserInventoryStartBinding) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryUserInventoryStartBinding(redacted)"))
}

// MarshalJSON prevents implicit export of private source metadata.
func (DirectoryUserInventoryStartBinding) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText prevents implicit export of private source metadata.
func (DirectoryUserInventoryStartBinding) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
