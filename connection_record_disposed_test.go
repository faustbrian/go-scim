package scim_test

import (
	"strings"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func TestConnectionRecordWithDisposedMappingsPreservesAdministrativeSnapshot(t *testing.T) {
	for _, policy := range []scim.DeprovisionPolicy{scim.Suspend, scim.RemoveMembership, scim.DeleteIdentity} {
		for _, version := range []uint64{1, 41, ^uint64(0)} {
			scope := validConnectionRecordScope()
			wantScope := scope
			record, err := scim.NewConnectionRecordWithDisposedMappings(scope, policy, version)
			if err != nil {
				t.Fatalf("disposed record rejected policy %d, version %d: %v", policy, version, err)
			}
			if record.Scope() != wantScope || record.DeprovisionPolicy() != policy || record.Version() != version {
				t.Fatalf("disposed record changed scope, policy %d or version %d", policy, version)
			}
			if !record.MappingsDisposed() || len(record.Mappings().Entries()) != 0 {
				t.Fatal("explicit disposed record did not retain its disposition with empty mappings")
			}
			scope.ProviderID = "changed-input-provider"
			returnedScope := record.Scope()
			returnedScope.ProviderID = "changed-output-provider"
			if record.Scope() != wantScope {
				t.Fatal("scope mutation changed the detached disposed record")
			}
		}
	}
}

func TestConnectionRecordWithDisposedMappingsRejectsInvalidScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*scim.ConnectionScope)
	}{
		{"empty tenant", func(s *scim.ConnectionScope) { s.TenantID = "" }},
		{"empty organization", func(s *scim.ConnectionScope) { s.OrganizationID = "" }},
		{"empty connection", func(s *scim.ConnectionScope) { s.ProviderConnectionID = "" }},
		{"legacy tenant", func(s *scim.ConnectionScope) { s.TenantID = "tenant-one" }},
		{"legacy organization", func(s *scim.ConnectionScope) { s.OrganizationID = "organization-one" }},
		{"legacy connection", func(s *scim.ConnectionScope) { s.ProviderConnectionID = "connection-one" }},
		{"zero tenant", func(s *scim.ConnectionScope) { s.TenantID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"zero organization", func(s *scim.ConnectionScope) { s.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"zero connection", func(s *scim.ConnectionScope) { s.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical tenant", func(s *scim.ConnectionScope) { s.TenantID = "AAAAAAAAAAAAAAAAAAAAAR" }},
		{"noncanonical organization", func(s *scim.ConnectionScope) { s.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAZ" }},
		{"noncanonical connection", func(s *scim.ConnectionScope) { s.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAR" }},
		{"padded tenant", func(s *scim.ConnectionScope) { s.TenantID = "AAAAAAAAAAAAAAAAAAAAAg==" }},
		{"padded organization", func(s *scim.ConnectionScope) { s.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAw==" }},
		{"padded connection", func(s *scim.ConnectionScope) { s.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAQ==" }},
		{"empty provider", func(s *scim.ConnectionScope) { s.ProviderID = "" }},
		{"whitespace provider", func(s *scim.ConnectionScope) { s.ProviderID = "provider private-probe" }},
		{"control provider", func(s *scim.ConnectionScope) { s.ProviderID = "provider\nprivate-probe" }},
		{"unicode provider", func(s *scim.ConnectionScope) { s.ProviderID = "provider-é-private-probe" }},
		{"slash provider", func(s *scim.ConnectionScope) { s.ProviderID = "provider/private-probe" }},
		{"backslash provider", func(s *scim.ConnectionScope) { s.ProviderID = `provider\private-probe` }},
		{"query provider", func(s *scim.ConnectionScope) { s.ProviderID = "provider?private-probe" }},
		{"fragment provider", func(s *scim.ConnectionScope) { s.ProviderID = "provider#private-probe" }},
		{"oversized provider", func(s *scim.ConnectionScope) { s.ProviderID = scim.ProviderID(strings.Repeat("p", 129)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := validConnectionRecordScope()
			tc.change(&scope)
			record, err := scim.NewConnectionRecordWithDisposedMappings(scope, scim.RemoveMembership, 1)
			assertRejectedDisposedConnectionRecord(t, record, err)
			for _, rejected := range []string{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID)} {
				assertConnectionErrorRedacted(t, err, rejected)
			}
		})
	}
}

func TestConnectionRecordWithDisposedMappingsRejectsInvalidPolicyAndVersion(t *testing.T) {
	for _, policy := range []scim.DeprovisionPolicy{0, 4, 255} {
		record, err := scim.NewConnectionRecordWithDisposedMappings(validConnectionRecordScope(), policy, 1)
		assertRejectedDisposedConnectionRecord(t, record, err)
	}
	for _, policy := range []scim.DeprovisionPolicy{scim.Suspend, scim.RemoveMembership, scim.DeleteIdentity} {
		record, err := scim.NewConnectionRecordWithDisposedMappings(validConnectionRecordScope(), policy, 0)
		assertRejectedDisposedConnectionRecord(t, record, err)
	}
}

func TestConnectionRecordMappingsDisposedRequiresExplicitSuccessfulConstruction(t *testing.T) {
	var zero scim.ConnectionRecord
	if zero.MappingsDisposed() {
		t.Fatal("zero record reports disposed mappings")
	}
	mappings, err := scim.NewMappingSet([]scim.Mapping{{Source: connectionMappingPath(t, "userName", nil), Target: "identity.userName"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []scim.DeprovisionPolicy{scim.Suspend, scim.RemoveMembership, scim.DeleteIdentity} {
		record, err := scim.NewConnectionRecord(validConnectionRecordScope(), mappings, policy, 1)
		if err != nil {
			t.Fatal(err)
		}
		if record.MappingsDisposed() || len(record.Mappings().Entries()) != 1 {
			t.Fatal("ordinary configured record reports disposed mappings or lost its mappings")
		}
		record, err = scim.NewConnectionRecord(validConnectionRecordScope(), scim.MappingSet{}, policy, 1)
		assertRejectedDisposedConnectionRecord(t, record, err)
	}
	for _, entries := range [][]scim.Mapping{nil, {}} {
		set, err := scim.NewMappingSet(entries)
		if err == nil || len(set.Entries()) != 0 {
			t.Fatal("ordinary mapping-set constructor accepted empty mappings")
		}
	}
}

func assertRejectedDisposedConnectionRecord(t *testing.T, record scim.ConnectionRecord, err error) {
	t.Helper()
	assertRejectedConnectionRecord(t, record, err)
	if record.MappingsDisposed() {
		t.Fatal("rejected record reports successfully disposed mappings")
	}
}
