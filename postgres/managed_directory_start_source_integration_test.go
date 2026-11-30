//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedDirectoryStartSourceRequiresExactLiveManagedConnection(t *testing.T) {
	f, service := managedGroupCreateFixture(t)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-start-source-provider", "managed-start-source-create"))
	if err != nil || created.Bearer.Token() == "" || created.Connection.Version() != 1 {
		t.Fatal("create the real managed source and retain its original issued bearer", err)
	}
	connectionScope := created.Connection.Scope()
	scope := scim.Scope{
		TenantID: connectionScope.TenantID, OrganizationID: connectionScope.OrganizationID,
		ProviderID: string(connectionScope.ProviderID), ConnectionID: string(connectionScope.ProviderConnectionID),
	}
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-start-sibling-provider", "managed-start-sibling-create"))
	if err != nil || sibling.Bearer.Token() == "" {
		t.Fatal("create an independently live managed sibling", err)
	}
	siblingConnectionScope := sibling.Connection.Scope()
	siblingScope := scim.Scope{
		TenantID: siblingConnectionScope.TenantID, OrganizationID: siblingConnectionScope.OrganizationID,
		ProviderID: string(siblingConnectionScope.ProviderID), ConnectionID: string(siblingConnectionScope.ProviderConnectionID),
	}
	source, err := service.SelectDirectoryStartSource(scope)
	if err != nil || source == nil {
		t.Fatal("select the trusted exact installed managed source without a bearer", err)
	}
	if _, err := json.Marshal(source); err == nil {
		t.Fatal("the managed start facade serialized borrowed source custody")
	}
	if _, ok := any(source).(interface {
		Execute(context.Context, scim.Request) (scim.Response, error)
	}); ok {
		t.Fatal("the start-only facade exposed protocol execution")
	}

	readStarted := time.Now().UTC()
	observation, err := source.ObserveDirectorySource(f.ctx, scope)
	if err != nil {
		t.Fatal("observe the exact active managed source through the start facade", err)
	}
	bindings, err := observation.Bindings()
	if err != nil || bindings.Scope != scope || bindings.ActorID != f.config.ActorID ||
		bindings.ConnectionVersion != created.Connection.Version() || bindings.ReadStartedAt.Before(readStarted) ||
		bindings.ReadStartedAt.After(time.Now().UTC()) || !bindings.ValidUntil.After(bindings.ReadStartedAt) ||
		bindings.ValidUntil.After(bindings.ReadStartedAt.Add(20*time.Second)) {
		t.Fatal("managed source proof lost its exact configured identity, base version or original freshness", err)
	}
	if _, err := observation.Field(); err != nil {
		t.Fatal("the facade did not return the native source dependency proof", err)
	}
	assertObservationDenied := func(t *testing.T, selected *ManagedDirectoryStartSource, requested scim.Scope) {
		t.Helper()
		denied, err := selected.ObserveDirectorySource(f.ctx, requested)
		if err == nil {
			t.Fatal("an inactive or mismatched selected source returned a live observation")
		}
		if projected, err := denied.Bindings(); err == nil || projected != (DirectorySourceBindings{}) {
			t.Fatal("a denied selected source returned usable source evidence", err)
		}
	}

	for _, tc := range []struct {
		name   string
		change func(*scim.Scope)
	}{
		{"wrong tenant", func(s *scim.Scope) { s.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
		{"wrong organization", func(s *scim.Scope) { s.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
		{"wrong provider", func(s *scim.Scope) { s.ProviderID = siblingScope.ProviderID }},
		{"wrong connection", func(s *scim.Scope) { s.ConnectionID = siblingScope.ConnectionID }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := scope
			tc.change(&foreign)
			selected, err := service.SelectDirectoryStartSource(foreign)
			if err != nil || selected == nil {
				t.Fatal("trusted non-IO composition rejected a structurally valid foreign scope", err)
			}
			assertObservationDenied(t, selected, foreign)
			assertObservationDenied(t, selected, scope)
			assertObservationDenied(t, source, foreign)
		})
	}

	for _, tc := range []struct {
		name   string
		change func(*scim.Scope)
	}{
		{"missing scope", func(s *scim.Scope) { *s = scim.Scope{} }},
		{"missing tenant", func(s *scim.Scope) { s.TenantID = "" }},
		{"malformed tenant", func(s *scim.Scope) { s.TenantID = "not-a-canonical-tenant" }},
		{"missing organization", func(s *scim.Scope) { s.OrganizationID = "" }},
		{"malformed organization", func(s *scim.Scope) { s.OrganizationID = "not-a-canonical-organization" }},
		{"missing provider", func(s *scim.Scope) { s.ProviderID = "" }},
		{"malformed provider", func(s *scim.Scope) { s.ProviderID = "invalid provider\n" }},
		{"missing connection", func(s *scim.Scope) { s.ConnectionID = "" }},
		{"malformed connection", func(s *scim.Scope) { s.ConnectionID = "not-a-canonical-connection" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			malformed := scope
			tc.change(&malformed)
			if selected, err := service.SelectDirectoryStartSource(malformed); err == nil || selected != nil {
				t.Fatal("missing or malformed scope selected a start source", err)
			}
		})
	}

	siblingSource, err := service.SelectDirectoryStartSource(siblingScope)
	if err != nil || siblingSource == nil {
		t.Fatal("select the sibling before deleting only the selected source", err)
	}
	deleted, err := service.ConnectionDelete(f.ctx, ConnectionDeleteRequest{
		Authentication: f.admin,
		Selector: scim.ConnectionDeleteRequest{
			ConnectionID: connectionScope.ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
		},
	})
	if err != nil || deleted.Validate() != nil || !deleted.Deletion.LocalAuthorityDenied ||
		deleted.Deletion.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the actual standalone pending deletion after source observation", err)
	}

	assertObservationDenied(t, source, scope)
	for range 2 {
		reselected, err := service.SelectDirectoryStartSource(scope)
		if err != nil || reselected == nil {
			t.Fatal("restart-safe non-IO composition rejected the original deletion-pending scope", err)
		}
		assertObservationDenied(t, reselected, scope)
	}
	// A detached proof retains its original deadline; it is not a fresh read of
	// the connection and cannot replace the facade's current admission above.
	if retained, err := observation.Bindings(); err == nil && retained != bindings {
		t.Fatal("retaining a prior proof renewed or changed its original source bindings")
	}

	siblingObservation, err := siblingSource.ObserveDirectorySource(f.ctx, siblingScope)
	if err != nil {
		t.Fatal("selected pending deletion denied an independently live sibling source", err)
	}
	siblingBindings, err := siblingObservation.Bindings()
	if err != nil || siblingBindings.Scope != siblingScope || siblingBindings.ConnectionVersion != sibling.Connection.Version() {
		t.Fatal("the sibling lost its exact source scope or unchanged base version", err)
	}
	reselectedSibling, err := service.SelectDirectoryStartSource(siblingScope)
	if err != nil || reselectedSibling == nil {
		t.Fatal("selected pending deletion prevented selecting the live sibling", err)
	}
	if _, err := reselectedSibling.ObserveDirectorySource(f.ctx, siblingScope); err != nil {
		t.Fatal("the freshly selected sibling could not observe its live source", err)
	}
}
