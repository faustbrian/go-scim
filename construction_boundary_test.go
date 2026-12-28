package scim_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-scim"
)

// TestNilErrorReportsSafeDefaults keeps a nil *Error safe on every accessor.
func TestNilErrorReportsSafeDefaults(t *testing.T) {
	var e *scim.Error
	if e.Error() != "scim: error" || e.StatusCode() != 500 || e.SCIMType() != "" || e.RetryAfterSeconds() != 0 {
		t.Fatal("a nil error reported unsafe defaults", e.Error(), e.StatusCode(), e.SCIMType(), e.RetryAfterSeconds())
	}
}

// TestCommandAndRequestRefuseDisclosure keeps WriteIntent and Request out of
// fmt output and JSON.
func TestCommandAndRequestRefuseDisclosure(t *testing.T) {
	for marker, value := range map[string]any{"scim.WriteIntent(redacted)": scim.WriteIntent{}, "scim.Request(redacted)": scim.Request{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, value); got != marker {
				t.Fatalf("%s printed %q under %s", marker, got, verb)
			}
		}
		if out, err := json.Marshal(value); err == nil || out != nil {
			t.Fatal("a custody-bearing value serialized", marker)
		}
	}
}

// TestNewUsersServiceRefusesEachInvalidField refuses every dependency,
// limit, timeout and URI defect with a 400 invalidValue error.
func TestNewUsersServiceRefusesEachInvalidField(t *testing.T) {
	base := protocolConfig(t)
	if _, err := scim.NewUsersService(base); err != nil {
		t.Fatal("the base configuration was refused", err)
	}
	for name, change := range map[string]func(*scim.Config){
		"nil store":              func(c *scim.Config) { c.Store = nil },
		"nil mapper":             func(c *scim.Config) { c.Mapper = nil },
		"nil authenticator":      func(c *scim.Config) { c.Authenticator = nil },
		"nil authorizer":         func(c *scim.Config) { c.Authorizer = nil },
		"invalid limits":         func(c *scim.Config) { c.Limits.PageDefault = 0 },
		"zero timeout":           func(c *scim.Config) { c.RequestTimeout = 0 },
		"timeout over a minute":  func(c *scim.Config) { c.RequestTimeout = time.Minute + time.Nanosecond },
		"unparsable base URL":    func(c *scim.Config) { c.BaseURL = "https://[::1" },
		"http base URL":          func(c *scim.Config) { c.BaseURL = "http://scim.example.test/v2" },
		"base URL without host":  func(c *scim.Config) { c.BaseURL = "https:///v2" },
		"base URL with user":     func(c *scim.Config) { c.BaseURL = "https://user@scim.example.test/v2" },
		"base URL with query":    func(c *scim.Config) { c.BaseURL = "https://scim.example.test/v2?x=1" },
		"base URL with fragment": func(c *scim.Config) { c.BaseURL = "https://scim.example.test/v2#x" },
		"base URL over the limit": func(c *scim.Config) {
			c.BaseURL = "https://scim.example.test/" + strings.Repeat("a", c.Limits.StringBytes)
		},
		"invalid documentation": func(c *scim.Config) { c.DocumentationURI = "not a uri" },
		"documentation too long": func(c *scim.Config) {
			c.DocumentationURI = "https://docs.example.test/" + strings.Repeat("a", c.Limits.StringBytes)
		},
		"discovery over response": func(c *scim.Config) { c.Limits.ResponseBytes = 64 },
	} {
		c := protocolConfig(t)
		change(&c)
		service, err := scim.NewUsersService(c)
		var typed *scim.Error
		if service != nil || !errors.As(err, &typed) || typed.StatusCode() != 400 || typed.SCIMType() != "invalidValue" {
			t.Fatal("an invalid configuration was admitted or misclassified", name, err)
		}
	}
}

// TestNewUsersServiceDefaultsTheClock admits a configuration without Now.
func TestNewUsersServiceDefaultsTheClock(t *testing.T) {
	c := protocolConfig(t)
	c.Now = nil
	if service, err := scim.NewUsersService(c); err != nil || service == nil {
		t.Fatal("a configuration without Now was refused", err)
	}
}

// protocolConfig is the Users protocol fixture's configuration.
func protocolConfig(t *testing.T) scim.Config {
	t.Helper()
	var config scim.Config
	configuredProtocolFixture(t, func(c *scim.Config) { config = *c })
	return config
}

// TestUnconstructedServicesAreUnavailable answers 503 from nil and zero
// services instead of panicking.
func TestUnconstructedServicesAreUnavailable(t *testing.T) {
	for name, execute := range map[string]func() (scim.Response, error){
		"nil users": func() (scim.Response, error) {
			return (*scim.UsersService)(nil).Execute(context.Background(), scim.Request{Operation: scim.ServiceProviderConfig})
		},
		"zero users": func() (scim.Response, error) {
			return (&scim.UsersService{}).Execute(context.Background(), scim.Request{Operation: scim.ServiceProviderConfig})
		},
		"nil combined": func() (scim.Response, error) {
			return (*scim.CombinedService)(nil).Execute(context.Background(), scim.Request{})
		},
		"zero combined": func() (scim.Response, error) {
			return (&scim.CombinedService{}).Execute(context.Background(), scim.Request{})
		},
	} {
		_, err := execute()
		var typed *scim.Error
		if !errors.As(err, &typed) || typed.StatusCode() != 503 {
			t.Fatal("an unconstructed service did not answer 503", name, err)
		}
	}
}
