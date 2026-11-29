package scim

import "context"

// ExecuteAdmittedSearch selects only combined root Search with a required
// synchronous trusted gate. Other operations return 501; a nil/inactive service
// or gate returns 503. Without a configured RootSnapshotter, Search retains 501.
// Current bearer/operation authority, bounded SearchRequest decoding and the
// existing typed mixed filter/sort/page/projection plan precede its one gate
// invocation, before the single scoped RootSnapshotter read.
//
// Inputs and gate are borrowed only for this call and must not be mutated
// concurrently. The gate receives the remaining original authority, request and
// parent budget, must honor ctx and retain no invocation or detached work. Only
// nil allows; UsersService.ExecuteAdmittedRead's redacted denial/retry rules apply.
// Cancellation, expiry, panic and protocol reentry through the gate's context or
// descendants fail closed, including invalid calls here before preflight. The
// final disclosure fence remains in force. Ordinary Combined/User/Group execution,
// typed admission selections, discovery and writes are unchanged.
func (s *CombinedService) ExecuteAdmittedSearch(parent context.Context, request Request, admit func(context.Context) *Error) (Response, error) {
	if markAdmissionReentry(parent) {
		return Response{}, failure(503, "")
	}
	if s == nil || s.users == nil || s.groups == nil || s.users.service == nil || s.groups.service == nil || admit == nil {
		return Response{}, failure(503, "")
	}
	if request.Operation != Search {
		return Response{}, failure(501, "")
	}
	return s.users.service.executeWithUsersAdmission(parent, request, guardUsersWriteAdmission(admit))
}
