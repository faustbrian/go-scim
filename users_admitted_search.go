package scim

import "context"

// ExecuteAdmittedSearch explicitly selects only UserSearch with a required
// synchronous trusted gate. Other operations return 501; a nil service or gate
// returns 503. Existing bounded SearchRequest decoding, current actual bearer
// authentication, operation authorization and filter/sort/page/projection
// validation precede its one invocation. The existing scoped Store snapshot and
// read disclosure follow only an allowed result; no query translation is added.
//
// Inputs and gate are borrowed only for this call and must not be mutated
// concurrently. The gate receives the remaining original authority, request and
// parent budget, must honor ctx and retain no invocation or detached work. Only
// nil allows; the redacted denial/retry rules of ExecuteAdmittedRead apply.
// Cancellation, expiry, panic and protocol reentry through the gate's context or
// descendants fail closed. The final disclosure fence remains in force. Ordinary
// Execute, admitted Get/List, mixed/Group search and writes are unchanged.
func (s *UsersService) ExecuteAdmittedSearch(parent context.Context, request Request, admit func(context.Context) *Error) (Response, error) {
	if s == nil || s.service == nil || admit == nil {
		return Response{}, failure(503, "")
	}
	if request.Operation != UserSearch {
		return Response{}, failure(501, "")
	}
	return s.service.executeWithUsersAdmission(parent, request, guardUsersWriteAdmission(admit))
}
