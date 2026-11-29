package scim

import identity "github.com/faustbrian/go-identity"

// TokenID identifies one exact managed bearer generation, never its secret.
// Possession grants no authority; the owner must bind its full connection scope.
type TokenID string

// ParseTokenID accepts only canonical nonzero 128-bit managed token identities.
func ParseTokenID(raw string) (TokenID, error) {
	id, err := identity.ParseSubjectID(raw)
	if err != nil {
		return "", failure(400, "invalidValue")
	}
	return TokenID(id), nil
}

// TokenRevocation is the closed propagation state of an exact token command.
// Zero is invalid. A state never authorizes a new command or reveals a bearer.
type TokenRevocation uint8

const (
	// Revoked means the original command committed local bearer withdrawal.
	Revoked TokenRevocation = iota + 1
	// AlreadyRevoked means the owner observed a prior withdrawal.
	AlreadyRevoked
	// PropagationPending means an owned propagation boundary is unresolved.
	PropagationPending
	// Unknown means the owner cannot yet determine the original outcome.
	Unknown
)
