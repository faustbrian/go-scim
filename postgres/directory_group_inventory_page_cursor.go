package scimpostgres

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// DirectoryGroupInventoryPageCursor privately retains the native source lens
// used by bounded inventory pages. Its distinct type cannot select a User
// continuation. Copies preserve exact source profile, epoch, keyset and original
// authority/deadline. An identically configured owner may be reconstructed while
// the consumer retains this typed value; durable process restart is not provided.
// It is not serializable, a permission, an SSO checkpoint or a repair request.
type DirectoryGroupInventoryPageCursor struct {
	source DirectoryUserInventoryPageCursor
}

func (DirectoryGroupInventoryPageCursor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryGroupInventoryPageCursor(redacted)"))
}

func (DirectoryGroupInventoryPageCursor) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (DirectoryGroupInventoryPageCursor) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
