package scim

import (
	"context"
	"errors"
	"fmt"
	"io"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionService is the closed organization/provider connection lifecycle.
// A trusted adapter binds the actual caller and transport for each request;
// selectors, versions, commands and retry keys confer no authority. Each call
// must independently enforce current authority, cancellation and native bounds.
// Unsupported selected profiles fail closed, never falling back to another
// transport. Implementations borrow their dependencies and start no detached work.
type ConnectionService interface {
	ConnectionCreate(context.Context, ConnectionCreateRequest) (ConnectionCreateResult, error)
	ConnectionDelete(context.Context, ConnectionDeleteRequest) (ConnectionDeleteResult, error)
	ConnectionGet(context.Context, ConnectionGetRequest) (ConnectionGetResult, error)
	ConnectionList(context.Context, ConnectionListRequest) (ConnectionListResult, error)
	ConnectionReconcile(context.Context, ConnectionReconcileRequest) (ConnectionReconcileResult, error)
	ConnectionRotate(context.Context, ConnectionRotateRequest) (ConnectionRotateResult, error)
	ConnectionTokenRevoke(context.Context, ConnectionTokenRevokeRequest) (ConnectionTokenRevokeResult, error)
	ConnectionUpdate(context.Context, ConnectionUpdateRequest) (ConnectionUpdateResult, error)
}

// ConnectionCreateRequest selects the exact organization/provider and mappings.
// The bound caller supplies tenant and actor; the existing native owner binds
// IdempotencyKey to the complete intent and its configured deprovision policy.
type ConnectionCreateRequest struct {
	OrganizationID organization.ID
	ProviderID     ProviderID
	Mappings       MappingSet
	IdempotencyKey identity.IdempotencyKey
}

// ConnectionCreateResult includes a bearer and its nonsecret TokenID only for
// the invocation that proves its own original commit. Metadata-only replay
// returns the original Connection without reissuing either credential field.
// It refuses implicit serialization; use an explicit authorized wire projection.
type ConnectionCreateResult struct {
	Connection ConnectionRecord
	Bearer     authentication.BearerCredential
	TokenID    TokenID
}

func (ConnectionCreateResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scim.ConnectionCreateResult(redacted)")
}

// MarshalJSON refuses implicit credential custody export.
func (ConnectionCreateResult) MarshalJSON() ([]byte, error) {
	return nil, errors.New("scim: credential result serialization forbidden")
}

// ConnectionGetRequest selects one managed connection under the bound caller.
type ConnectionGetRequest struct{ ConnectionID ConnectionID }

// ConnectionGetResult contains only the detached redacted administrative record.
type ConnectionGetResult struct{ Connection ConnectionRecord }

// ConnectionListRequest selects one bounded live page in the exact organization.
// Cursor is the opaque continuation issued by the same native owner and scope.
type ConnectionListRequest struct {
	OrganizationID organization.ID
	Cursor         string
	Limit          uint16
}

// ConnectionListResult contains detached records and an empty final NextCursor.
// It is a live page, not an immutable multi-page transaction snapshot.
type ConnectionListResult struct {
	Connections []ConnectionRecord
	NextCursor  string
}

// ConnectionRotateRequest executes the original server-prepared command.
// Preparation remains with its existing authority owner; a command is recovery
// identity, not current permission or authority to generate a new bearer.
type ConnectionRotateRequest struct {
	ConnectionID    ConnectionID
	ExpectedVersion uint64
	Command         identity.Command
}

// PreviousBearerDisposition is the closed original predecessor disposition.
// Zero is invalid; this profile provides no bearer overlap or grace period.
type PreviousBearerDisposition uint8

// PreviousBearerRevoked means withdrawal and successor installation committed
// together in the native owner's protected transaction.
const PreviousBearerRevoked PreviousBearerDisposition = 1

// ConnectionRotateResult reveals a successor only to its original committing
// invocation. Recovery contains original redacted metadata, never a new bearer.
type ConnectionRotateResult struct {
	Connection                ConnectionRecord
	PreviousCredentialID      identity.SubjectID
	PreviousBearerDisposition PreviousBearerDisposition
	Bearer                    authentication.BearerCredential
	TokenID                   TokenID
}

func (ConnectionRotateResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scim.ConnectionRotateResult(redacted)")
}

// MarshalJSON refuses implicit credential custody export.
func (ConnectionRotateResult) MarshalJSON() ([]byte, error) {
	return nil, errors.New("scim: credential result serialization forbidden")
}

// ConnectionTokenRevokeRequest identifies one exact original token command.
// It neither deletes the connection nor authorizes withdrawal of a successor.
type ConnectionTokenRevokeRequest struct {
	ConnectionID    ConnectionID
	ExpectedVersion uint64
	TokenID         TokenID
	Command         identity.Command
}

// ConnectionTokenRevokeResult contains only original committed propagation.
type ConnectionTokenRevokeResult struct{ Propagation TokenRevocation }

// ConnectionUpdateRequest replaces configured mappings and deprovision policy
// at one exact current version. IdempotencyKey recovers the original intent;
// the owner rejects unsupported policy rather than approximating its effect.
type ConnectionUpdateRequest struct {
	OrganizationID    organization.ID
	ProviderID        ProviderID
	ConnectionID      ConnectionID
	ExpectedVersion   uint64
	Mappings          MappingSet
	DeprovisionPolicy DeprovisionPolicy
	IdempotencyKey    identity.IdempotencyKey
}
