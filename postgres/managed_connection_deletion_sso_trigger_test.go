package scimpostgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The deletion request a cascade's acknowledgements read is either the
// administrator's managed deletion, naming its user, or the organization
// deletion service actor's admission, naming no user; a mixed lineage or any
// other operation is refused.
func TestConnectionDeletionTriggerLineageAcceptsOnlyTheTwoAdmissions(t *testing.T) {
	service := organizationDeletionStepOperation("admit").OperationID
	for _, c := range []struct {
		name      string
		operation string
		user      string
		accepted  bool
	}{
		{"administrator", managedDeleteAction, "admin-a", true},
		{"service actor", service, "", true},
		{"administrator without user", managedDeleteAction, "", false},
		{"service actor with user", service, "admin-a", false},
		{"other service step", organizationDeletionStepOperation("settle").OperationID, "", false},
		{"other operation", "identity.scim.connection-update", "admin-a", false},
	} {
		if got := connectionDeletionTriggerLineage(connectionDeletionSSOTrigger{OperationID: c.operation, UserID: identity.UserID(c.user)}); got != c.accepted {
			t.Fatal("the deletion request lineage was decided wrongly", c.name, got)
		}
	}
}
