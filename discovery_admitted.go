package scim

import (
	"context"
	"strings"
	"unicode/utf8"
)

// ExecuteAdmittedDiscovery selects only SchemasList, SchemaGet,
// ResourceTypesList and ResourceTypeGet from the existing combined catalog.
// Other operations return 501; a nil/inactive service or gate returns 503.
// Current bearer authentication and exact operation authorization precede
// bounded profile validation and one required synchronous trusted gate.
// Requests must have no body, query, If-Match or idempotency key. Collections
// have no target; SchemaGet accepts bounded literal schema URNs and
// ResourceTypeGet accepts safe resource-type IDs. Unknown structurally valid
// IDs consume admission before returning 404; lookup is case-sensitive.
//
// Inputs and gate are borrowed only for this call and must not be mutated
// concurrently. The gate receives the remaining original authority, request
// and parent budget, must honor ctx, retain no invocation/context and start no
// detached work. Only nil allows; ExecuteAdmittedRead's redacted denial/retry
// rules apply. Cancellation, expiry, panic and protocol reentry through its
// context or descendants fail closed, including invalid calls here before
// preflight. The existing catalog renderer, bounds and final disclosure fence
// remain controlling. No new authority, resource I/O, quota engine, native
// storage or HTTP route is selected. Ordinary discovery, ServiceProviderConfig,
// Bulk and sibling admission selections are unchanged.
func (s *CombinedService) ExecuteAdmittedDiscovery(parent context.Context, request Request, admit func(context.Context) *Error) (Response, error) {
	if markAdmissionReentry(parent) {
		return Response{}, failure(503, "")
	}
	if s == nil || s.users == nil || s.groups == nil || s.users.service == nil || s.groups.service == nil || admit == nil {
		return Response{}, failure(503, "")
	}
	switch request.Operation {
	case SchemasList, SchemaGet, ResourceTypesList, ResourceTypeGet:
		return s.users.service.executeWithUsersAdmission(parent, request, guardUsersWriteAdmission(admit))
	default:
		return Response{}, failure(501, "")
	}
}

func validateAdmittedDiscovery(request Request) *Error {
	if len(request.Body) != 0 || request.Query != (Query{}) || request.IfMatch != "" || request.IdempotencyKey != "" {
		return failure(400, "invalidValue")
	}
	switch request.Operation {
	case ServiceProviderConfig, SchemasList, ResourceTypesList:
		if request.ResourceID != "" {
			return failure(400, "invalidValue")
		}
	case SchemaGet:
		// Schema identities follow the configured extension URN domain, not the
		// shorter resource-ID bound; valid unknown URNs still reach admission.
		if !utf8.ValidString(request.ResourceID) || !strings.HasPrefix(request.ResourceID, "urn:") || !validURI(request.ResourceID) {
			return failure(400, "invalidValue")
		}
	case ResourceTypeGet:
		if !safeID(request.ResourceID) {
			return failure(400, "invalidValue")
		}
	}
	return nil
}
