package scim_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"

	"github.com/faustbrian/go-scim"
)

// hostileGetStore returns the stored resource rewritten by mutate.
type hostileGetStore struct {
	*protocolStore
	mutate func(scim.Resource) scim.Resource
}

func (s hostileGetStore) Get(ctx context.Context, scope scim.Scope, id string) (scim.Resource, error) {
	r, err := s.protocolStore.Get(ctx, scope, id)
	if err != nil {
		return r, err
	}
	return s.mutate(r), nil
}

// TestGetRefusesAResourceThatBreaksTheStoreContract creates an extended user
// through the ordinary fixture, then reads it through a store that returns a
// corrupted projection. Each corruption is refused with 503 instead of being
// projected.
func TestGetRefusesAResourceThatBreaksTheStoreContract(t *testing.T) {
	var config scim.Config
	f := configuredProtocolFixture(t, func(c *scim.Config) { extensionConfig(c); config = *c })
	created := f.call(t, scim.UserCreate, "", "", `{"schemas":["`+userURN+`","`+extensionURN+`"],"userName":"stored","`+extensionURN+`":{"code":"A","rank":1}}`)
	id := object(t, created.Body)["id"].(string)
	attributes := func(r scim.Resource, change func(map[string]any)) scim.Resource {
		copied := map[string]any{}
		for k, v := range r.Attributes {
			copied[k] = v
		}
		change(copied)
		r.Attributes = copied
		return r
	}
	for name, mutate := range map[string]func(scim.Resource) scim.Resource{
		"another resource ID": func(r scim.Resource) scim.Resource { r.ID = "another-id"; return r },
		"invalid UTF-8 value": func(r scim.Resource) scim.Resource {
			return attributes(r, func(a map[string]any) { a["displayName"] = "\xff" })
		},
		"extension not an object": func(r scim.Resource) scim.Resource {
			return attributes(r, func(a map[string]any) { a[extensionURN] = "flat" })
		},
		"mistyped extension member": func(r scim.Resource) scim.Resource {
			return attributes(r, func(a map[string]any) { a[extensionURN] = map[string]any{"rank": "one"} })
		},
		"core schema undeclared": func(r scim.Resource) scim.Resource { r.Schemas = []string{extensionURN}; return r },
		"required userName missing": func(r scim.Resource) scim.Resource {
			return attributes(r, func(a map[string]any) { delete(a, "userName") })
		},
		"extension data undeclared": func(r scim.Resource) scim.Resource { r.Schemas = []string{userURN}; return r },
	} {
		c := config
		c.Store = hostileGetStore{protocolStore: f.store, mutate: mutate}
		service, err := scim.NewUsersService(c)
		if err != nil {
			t.Fatal(err)
		}
		g := &protocolFixture{service: service, store: f.store}
		if err := g.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: id}, 503, ""); err == nil {
			t.Fatal("a corrupted resource was projected", name)
		}
	}
}

// TestGetRefusesAStoredResourceOverResponseBytes refuses a stored resource
// whose representation exceeds ResponseBytes with 400; GET may not carry the
// tooMany type, so the response has none.
func TestGetRefusesAStoredResourceOverResponseBytes(t *testing.T) {
	var config scim.Config
	f := configuredProtocolFixture(t, func(c *scim.Config) { config = *c })
	created := f.call(t, scim.UserCreate, "", "", userBody("large", ""))
	id := object(t, created.Body)["id"].(string)
	config.Limits.ResponseBytes = 12 << 10
	config.Store = hostileGetStore{protocolStore: f.store, mutate: func(r scim.Resource) scim.Resource {
		copied := map[string]any{"displayName": strings.Repeat("d", 13<<10)}
		for k, v := range r.Attributes {
			if k != "displayName" {
				copied[k] = v
			}
		}
		r.Attributes = copied
		return r
	}}
	service, err := scim.NewUsersService(config)
	if err != nil {
		t.Fatal(err)
	}
	g := &protocolFixture{service: service, store: f.store}
	if err := g.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: id}, 400, ""); err.SCIMType() != "" {
		t.Fatal("GET exposed a scimType it may not carry", err.SCIMType())
	}
}

// TestRequestEnvelopeRefusals refuses an unsafe resource ID with 404 and a
// media type parameter other than charset=utf-8 with 415, and truncates the
// error detail to ErrorDetailBytes.
func TestRequestEnvelopeRefusals(t *testing.T) {
	f := newProtocolFixture(t)
	f.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: "a/b"}, 404, "")
	f.deny(t, scim.Request{Operation: scim.UserCreate, ContentType: "application/scim+json; profile=other", Body: []byte(userBody("media", ""))}, 415, "")
	short := configuredProtocolFixture(t, func(c *scim.Config) { c.Limits.ErrorDetailBytes = 3 })
	err := short.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: "a/b"}, 404, "")
	if err.Error() != "scim: Res" {
		t.Fatal("the error detail was not truncated to ErrorDetailBytes", err.Error())
	}
}

// TestAuthorityLapseAtAnyPointFailsClosed advances the clock past the
// connection's authority after each possible number of clock reads. Every
// request either completes normally or fails closed with 401 or 503 and no
// body; none returns another status.
func TestAuthorityLapseAtAnyPointFailsClosed(t *testing.T) {
	seed := newProtocolFixture(t)
	created := seed.call(t, scim.UserCreate, "", "", userBody("lapse", ""))
	id := object(t, created.Body)["id"].(string)
	requests := []scim.Request{
		{Operation: scim.ServiceProviderConfig},
		{Operation: scim.UserList},
		{Operation: scim.UserGet, ResourceID: id},
	}
	closed := map[int]bool{}
	for reads := 0; reads <= 12; reads++ {
		for _, request := range requests {
			var config scim.Config
			configuredProtocolFixture(t, func(c *scim.Config) { config = *c })
			config.Store = seed.store
			calls := 0
			config.Now = func() time.Time {
				calls++
				if calls > reads {
					return fixtureNow.Add(time.Hour)
				}
				return fixtureNow
			}
			service, err := scim.NewUsersService(config)
			if err != nil {
				t.Fatal(err)
			}
			request.Credential = authentication.NewBearerCredential("fixture-connection")
			out, err := service.Execute(context.Background(), request)
			if reads == 12 && (err != nil || out.Status != 200) {
				t.Fatal("twelve clock reads no longer cover a whole request", request.Operation, err)
			}
			if err == nil {
				if out.Status != 200 {
					t.Fatal("a lapsed-authority request succeeded with another status", request.Operation, reads, out.Status)
				}
				continue
			}
			var typed *scim.Error
			if !errors.As(err, &typed) || (typed.StatusCode() != 401 && typed.StatusCode() != 503) || len(out.Body) != 0 {
				t.Fatal("an authority lapse did not fail closed", request.Operation, reads, err)
			}
			closed[typed.StatusCode()] = true
		}
	}
	if !closed[401] || !closed[503] {
		t.Fatal("the lapse sweep never reached both refusal points", closed)
	}
}

// TestGetRefusesAnInvalidQueryAndPaddedBearers refuses a GET with an
// invalid query, and a bearer whose padding is followed by more characters.
func TestGetRefusesAnInvalidQueryAndPaddedBearers(t *testing.T) {
	f := newProtocolFixture(t)
	created := f.call(t, scim.UserCreate, "", "", userBody("query", ""))
	id := object(t, created.Body)["id"].(string)
	f.deny(t, scim.Request{Operation: scim.UserGet, ResourceID: id, Query: scim.Query{SortOrder: "upward"}}, 400, "invalidValue")
	for _, token := range []string{"fixture-connection=", "abc=d"} {
		_, err := f.service.Execute(context.Background(), scim.Request{Operation: scim.UserGet, ResourceID: id, Credential: authentication.NewBearerCredential(token)})
		var typed *scim.Error
		if !errors.As(err, &typed) || typed.StatusCode() != 401 {
			t.Fatal("an unrecognized or malformed bearer was admitted", token, err)
		}
	}
}

// TestAdmittedEntryPointRefusesANilContext answers 503 with no body when an
// admitted entry point is called without a context.
func TestAdmittedEntryPointRefusesANilContext(t *testing.T) {
	f := newGroupFixture(t, nil)
	var ctx context.Context
	out, err := f.service.ExecuteAdmittedRead(ctx, scim.Request{Operation: scim.GroupList, Credential: authentication.NewBearerCredential("fixture-connection")}, func(context.Context) *scim.Error { return nil })
	var typed *scim.Error
	if !errors.As(err, &typed) || typed.StatusCode() != 503 || len(out.Body) != 0 {
		t.Fatal("a nil context reached the admitted read", err)
	}
}
