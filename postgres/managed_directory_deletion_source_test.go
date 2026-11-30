package scimpostgres

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedDirectoryPendingDeletionFields(t *testing.T) {
	connection := scim.ConnectionScope{
		TenantID: "AAAAAAAAAAAAAAAAAAAABQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAABg", ProviderID: "provider-a",
		ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ",
	}
	selector := &ManagedDirectoryStartSource{owner: &ManagedConnectionService{}, scope: scim.Scope{
		TenantID: connection.TenantID, OrganizationID: connection.OrganizationID,
		ProviderID: string(connection.ProviderID), ConnectionID: string(connection.ProviderConnectionID),
	}}
	scope := ConnectionDeletionBulkScope{
		Connection: connection, CascadeID: "AAAAAAAAAAAAAAAAAAAAAg",
		Generation: 1, AggregateVersion: 2, TriggerEventID: strings.Repeat("a", 64),
	}
	want := map[string]identity.FeatureValue{
		"connection-deletion.tenant":            {Kind: identity.FeatureText, Text: "AAAAAAAAAAAAAAAAAAAABQ"},
		"connection-deletion.organization":      {Kind: identity.FeatureText, Text: "AAAAAAAAAAAAAAAAAAAABg"},
		"connection-deletion.provider":          {Kind: identity.FeatureText, Text: "provider-a"},
		"connection-deletion.connection":        {Kind: identity.FeatureText, Text: "AAAAAAAAAAAAAAAAAAAAAQ"},
		"connection-deletion.cascade":           {Kind: identity.FeatureText, Text: "AAAAAAAAAAAAAAAAAAAAAg"},
		"connection-deletion.trigger-event":     {Kind: identity.FeatureText, Text: strings.Repeat("a", 64)},
		"connection-deletion.generation":        {Kind: identity.FeatureUint64, Uint64: 1},
		"connection-deletion.aggregate-version": {Kind: identity.FeatureUint64, Uint64: 2},
	}
	fields, err := selector.PendingDeletionFields(scope)
	actual := make(map[string]identity.FeatureValue, len(fields))
	for _, field := range fields {
		actual[field.Name] = field.Value
	}
	if err != nil || len(fields) != len(want) || !reflect.DeepEqual(actual, want) {
		t.Fatal("did not bind every exact deletion scope field", err)
	}

	foreign := scope
	foreign.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAABw"
	if fields, err := selector.PendingDeletionFields(foreign); fields != nil || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("foreign scope acquired command fields", err)
	}
	invalid := scope
	invalid.TriggerEventID = "invalid"
	if fields, err := selector.PendingDeletionFields(invalid); fields != nil || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("malformed scope acquired command fields", err)
	}
	var absent *ManagedDirectoryStartSource
	if fields, err := absent.PendingDeletionFields(scope); fields != nil || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("unconfigured selector acquired command fields", err)
	}
}
