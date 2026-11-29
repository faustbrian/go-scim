package scim

import "context"

// ExecuteAdmittedSearch selects only GroupSearch with a required synchronous
// trusted gate. Other operations return 501; a nil service or gate returns 503.
// Existing bounded SearchRequest decoding, current bearer authentication,
// operation authorization and filter/sort/page/projection validation precede
// its one invocation, before the existing scoped GroupStore snapshot.
//
// Inputs and gate are borrowed only for this call and must not be mutated
// concurrently. The gate receives the remaining original authority, request and
// parent budget, must honor ctx and retain no invocation/context or detached
// work. Only nil allows; ExecuteAdmittedRead's redacted denial/retry rules apply.
// Cancellation, expiry, panic and protocol reentry through the gate's context or
// descendants fail closed, including invalid calls to this entry point before
// preflight. The final disclosure fence remains in force. Ordinary execution,
// admitted Get/List, User/mixed search, discovery and writes are unchanged.
func (s *GroupsService) ExecuteAdmittedSearch(parent context.Context, request Request, admit func(context.Context) *Error) (Response, error) {
	if markAdmissionReentry(parent) {
		return Response{}, failure(503, "")
	}
	if s == nil || s.service == nil || admit == nil {
		return Response{}, failure(503, "")
	}
	if request.Operation != GroupSearch {
		return Response{}, failure(501, "")
	}
	return s.service.executeWithUsersAdmission(parent, request, guardUsersWriteAdmission(admit))
}
