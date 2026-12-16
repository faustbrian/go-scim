package scimpostgres

import (
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestConfiguredDirectorySourceActorUsesOnlyExactImmutableConfiguration(t *testing.T) {
	c := directorySourceActorConfig()
	// No pool, directory, protocol, envelope, policy, admission or observation
	// exists. Even credential expiry cannot make this selection an authority read.
	c.CredentialExpiresAt = time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)
	owner := &GroupsService{native: &Service{config: func() Config { return c }}}
	for range 2 {
		actor, err := owner.ConfiguredDirectorySourceActor(c.Scope)
		if err != nil || actor != c.ActorID {
			t.Fatal("exact configured source did not return its service actor without runtime custody")
		}
	}
}

func TestConfiguredDirectorySourceActorRejectsEveryForeignOrEmptyScopeDimension(t *testing.T) {
	c := directorySourceActorConfig()
	owner := &GroupsService{native: &Service{config: func() Config { return c }}}
	cases := []struct {
		name string
		edit func(*scim.Scope)
	}{
		{"foreign tenant", func(s *scim.Scope) { s.TenantID = "other-tenant" }},
		{"foreign organization", func(s *scim.Scope) { s.OrganizationID = "other-org" }},
		{"foreign provider", func(s *scim.Scope) { s.ProviderID = "other-provider" }},
		{"foreign connection", func(s *scim.Scope) { s.ConnectionID = "other-connection" }},
		{"empty tenant", func(s *scim.Scope) { s.TenantID = "" }},
		{"empty organization", func(s *scim.Scope) { s.OrganizationID = "" }},
		{"empty provider", func(s *scim.Scope) { s.ProviderID = "" }},
		{"empty connection", func(s *scim.Scope) { s.ConnectionID = "" }},
		{"zero scope", func(s *scim.Scope) { *s = scim.Scope{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope := c.Scope
			tc.edit(&scope)
			if actor, err := owner.ConfiguredDirectorySourceActor(scope); err == nil || actor != "" {
				t.Fatal("foreign or empty scope selected a configured actor")
			}
		})
	}
}

func TestConfiguredDirectorySourceActorRejectsMissingOwnerOrConfiguration(t *testing.T) {
	var missing *GroupsService
	for _, owner := range []*GroupsService{
		missing,
		{},
		{native: &Service{}},
		{native: &Service{config: func() Config { return Config{} }}},
	} {
		if actor, err := owner.ConfiguredDirectorySourceActor(directorySourceActorConfig().Scope); err == nil || actor != "" {
			t.Fatal("missing owner or configuration selected an actor")
		}
	}
}

func TestConfiguredDirectorySourceActorRejectsMalformedConfigurationEvenForMatchingScope(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"empty actor", func(c *Config) { c.ActorID = "" }},
		{"actor path", func(c *Config) { c.ActorID = "invalid/actor" }},
		{"actor whitespace", func(c *Config) { c.ActorID = "invalid actor" }},
		{"actor too long", func(c *Config) { c.ActorID = identity.ActorID(strings.Repeat("a", 129)) }},
		{"empty tenant", func(c *Config) { c.Scope.TenantID = "" }},
		{"tenant outside native audit profile", func(c *Config) { c.Scope.TenantID = "invalid.tenant" }},
		{"empty organization", func(c *Config) { c.Scope.OrganizationID = "" }},
		{"organization path", func(c *Config) { c.Scope.OrganizationID = "invalid/org" }},
		{"empty provider", func(c *Config) { c.Scope.ProviderID = "" }},
		{"provider query", func(c *Config) { c.Scope.ProviderID = "invalid?provider" }},
		{"empty connection", func(c *Config) { c.Scope.ConnectionID = "" }},
		{"connection outside native audit profile", func(c *Config) { c.Scope.ConnectionID = "invalid.connection" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := directorySourceActorConfig()
			tc.edit(&c)
			owner := &GroupsService{native: &Service{config: func() Config { return c }}}
			if actor, err := owner.ConfiguredDirectorySourceActor(c.Scope); err == nil || actor != "" {
				t.Fatal("malformed matching configuration selected an actor")
			}
		})
	}
}

func directorySourceActorConfig() Config {
	return Config{
		Scope:   scim.Scope{TenantID: "tenant-a", OrganizationID: "org-a", ProviderID: "provider-a", ConnectionID: "connection-a"},
		ActorID: identity.ActorID("scim-service-actor-a"),
	}
}
