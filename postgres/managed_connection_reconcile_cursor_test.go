package scimpostgres

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

type managedReconcileCursorFixture struct {
	scope         scim.ConnectionScope
	selector      scim.ConnectionReconcileRequest
	configuration string
	limits        scim.Limits
	key           [32]byte
}

func newManagedReconcileCursorFixture() managedReconcileCursorFixture {
	return managedReconcileCursorFixture{
		scope: scim.ConnectionScope{
			TenantID: identity.TenantID(managedConnectionCursorTestID(1)), OrganizationID: organization.ID(managedConnectionCursorTestID(2)),
			ProviderID: "directory-one", ProviderConnectionID: scim.ConnectionID(managedConnectionCursorTestID(3)),
		},
		selector: scim.ConnectionReconcileRequest{
			ConnectionID: scim.ConnectionID(managedConnectionCursorTestID(3)), ExpectedVersion: 7, Mode: scim.ConnectionReconcileDryRun, Limit: 5,
		},
		configuration: "reconcile-profile-v1", limits: scim.DefaultLimits(), key: [32]byte{9},
	}
}

func (f managedReconcileCursorFixture) encode(position managedReconcilePosition) string {
	return encodeManagedReconcileCursor(f.scope, f.selector, f.configuration, f.limits, position, f.key)
}

func (f managedReconcileCursorFixture) decode(raw string) (managedReconcilePosition, bool) {
	f.selector.Cursor = raw
	return decodeManagedReconcileCursor(f.scope, f.selector, f.configuration, f.limits, f.key)
}

func TestManagedReconcileCursorRoundTripsCanonicalUserAndGroupPositions(t *testing.T) {
	fixture := newManagedReconcileCursorFixture()
	if got, ok := fixture.decode(""); !ok || got != (managedReconcilePosition{resourceType: "User"}) {
		t.Fatal("empty input did not select the initial User page")
	}
	for _, position := range []managedReconcilePosition{
		{resourceType: "User", after: managedConnectionCursorTestID(4)},
		{resourceType: "Group"},
		{resourceType: "Group", after: managedConnectionCursorTestID(5)},
	} {
		t.Run(position.resourceType+"/"+position.after, func(t *testing.T) {
			raw := fixture.encode(position)
			if len(raw) != 75 {
				t.Fatal("next-page cursor did not use its bounded wire shape")
			}
			if got, ok := fixture.decode(raw); !ok || got != position || fixture.encode(got) != raw {
				t.Fatal("next-page cursor did not preserve the exact canonical position")
			}
			wire, err := base64.RawURLEncoding.Strict().DecodeString(raw)
			if err != nil || len(wire) != 56 || wire[0] != 1 {
				t.Fatal("cursor did not contain only version, resource kind, keyset ID and MAC")
			}
		})
	}
	if fixture.encode(managedReconcilePosition{resourceType: "User"}) != "" {
		t.Fatal("initial User selection was promoted to a received continuation")
	}
}

func TestManagedReconcileCursorBindsCompleteScopeAndExactDryRunPlan(t *testing.T) {
	fixture := newManagedReconcileCursorFixture()
	raw := fixture.encode(managedReconcilePosition{resourceType: "User", after: managedConnectionCursorTestID(4)})
	for _, test := range []struct {
		name   string
		change func(*managedReconcileCursorFixture)
	}{
		{"tenant", func(f *managedReconcileCursorFixture) {
			f.scope.TenantID = identity.TenantID(managedConnectionCursorTestID(6))
		}},
		{"organization", func(f *managedReconcileCursorFixture) {
			f.scope.OrganizationID = organization.ID(managedConnectionCursorTestID(6))
		}},
		{"provider", func(f *managedReconcileCursorFixture) { f.scope.ProviderID = "directory-two" }},
		{"connection", func(f *managedReconcileCursorFixture) {
			f.scope.ProviderConnectionID = scim.ConnectionID(managedConnectionCursorTestID(6))
			f.selector.ConnectionID = f.scope.ProviderConnectionID
		}},
		{"version", func(f *managedReconcileCursorFixture) { f.selector.ExpectedVersion++ }},
		{"mode", func(f *managedReconcileCursorFixture) { f.selector.Mode = scim.ConnectionReconcileApply }},
		{"limit", func(f *managedReconcileCursorFixture) { f.selector.Limit++ }},
		{"configuration", func(f *managedReconcileCursorFixture) { f.configuration += "-next" }},
		{"key", func(f *managedReconcileCursorFixture) { f.key[0]++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := fixture
			test.change(&changed)
			if got, ok := changed.decode(raw); ok || got != (managedReconcilePosition{}) {
				t.Fatal("next-page cursor escaped its exact original plan")
			}
		})
	}
	fields := reflect.TypeOf(fixture.limits)
	for i := 0; i < fields.NumField(); i++ {
		t.Run(fields.Field(i).Name, func(t *testing.T) {
			changed := fixture
			field := reflect.ValueOf(&changed.limits).Elem().Field(i)
			field.SetInt(field.Int() - 1)
			if changed.selector.Validate(changed.limits) != nil {
				t.Fatal("changed effective limit fixture is not valid")
			}
			if got, ok := changed.decode(raw); ok || got != (managedReconcilePosition{}) {
				t.Fatal("changed effective limit retained the original continuation")
			}
		})
	}
}

func TestManagedReconcileCursorRejectsInvalidBindingBeforeInitialOrLaterPage(t *testing.T) {
	fixture := newManagedReconcileCursorFixture()
	position := managedReconcilePosition{resourceType: "User", after: managedConnectionCursorTestID(4)}
	raw := fixture.encode(position)
	for _, change := range []func(*managedReconcileCursorFixture){
		func(f *managedReconcileCursorFixture) { f.scope.TenantID = "" },
		func(f *managedReconcileCursorFixture) { f.scope.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(f *managedReconcileCursorFixture) { f.scope.ProviderID = "invalid/provider" },
		func(f *managedReconcileCursorFixture) { f.scope.ProviderID = "invalid provider" },
		func(f *managedReconcileCursorFixture) { f.scope.ProviderID = scim.ProviderID(strings.Repeat("x", 129)) },
		func(f *managedReconcileCursorFixture) {
			f.scope.ProviderConnectionID = scim.ConnectionID(managedConnectionCursorTestID(5))
		},
		func(f *managedReconcileCursorFixture) { f.selector.ConnectionID = "legacy-id" },
		func(f *managedReconcileCursorFixture) { f.selector.ExpectedVersion = 0 },
		func(f *managedReconcileCursorFixture) { f.selector.Mode = scim.ConnectionReconcileApply },
		func(f *managedReconcileCursorFixture) { f.selector.Mode = 255 },
		func(f *managedReconcileCursorFixture) { f.selector.Limit = 0 },
		func(f *managedReconcileCursorFixture) { f.selector.Limit = 1001 },
		func(f *managedReconcileCursorFixture) { f.configuration = "" },
		func(f *managedReconcileCursorFixture) { f.configuration = "invalid configuration" },
		func(f *managedReconcileCursorFixture) { f.configuration = strings.Repeat("x", 129) },
		func(f *managedReconcileCursorFixture) { f.limits.SnapshotBytes = 0 },
		func(f *managedReconcileCursorFixture) { f.limits.StringBytes = 74 },
		func(f *managedReconcileCursorFixture) { f.key = [32]byte{} },
	} {
		changed := fixture
		change(&changed)
		if changed.encode(position) != "" {
			t.Fatal("invalid binding produced a continuation")
		}
		for _, candidate := range []string{"", raw} {
			if got, ok := changed.decode(candidate); ok || got != (managedReconcilePosition{}) {
				t.Fatal("invalid binding selected an initial or subsequent page")
			}
		}
	}
	for _, position := range []managedReconcilePosition{
		{}, {resourceType: "user", after: managedConnectionCursorTestID(4)},
		{resourceType: "User"}, {resourceType: "User", after: "legacy-id"},
		{resourceType: "Group", after: "AAAAAAAAAAAAAAAAAAAAAA"},
		{resourceType: "User", after: managedConnectionCursorTestID(4)[:21] + "B"},
	} {
		if fixture.encode(position) != "" {
			t.Fatal("invalid resource kind or noncanonical resource ID produced a continuation")
		}
	}
}

func TestManagedReconcileCursorRejectsMalformedMutatedAndSiblingInputs(t *testing.T) {
	fixture := newManagedReconcileCursorFixture()
	raw := fixture.encode(managedReconcilePosition{resourceType: "User", after: managedConnectionCursorTestID(4)})
	for _, candidate := range []string{
		"not-a-cursor", raw[:len(raw)-1], raw + "x", raw + "=", " " + raw, raw + "\n",
		raw[:20] + "\r" + raw[21:], strings.Repeat("x", 65537),
		encodeManagedConnectionCursor(fixture.scope.TenantID, fixture.scope.OrganizationID, fixture.selector.ConnectionID, fixture.key),
	} {
		if got, ok := fixture.decode(candidate); ok || got != (managedReconcilePosition{}) {
			t.Fatal("malformed or sibling cursor selected a page")
		}
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	for i := range wire {
		changed := append([]byte(nil), wire...)
		changed[i] ^= 1
		if got, ok := fixture.decode(base64.RawURLEncoding.EncodeToString(changed)); ok || got != (managedReconcilePosition{}) {
			t.Fatalf("mutated cursor byte %d selected a page", i)
		}
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, raw[len(raw)-1])
	alias := raw[:len(raw)-1] + string(alphabet[last+1])
	if got, ok := fixture.decode(alias); ok || got != (managedReconcilePosition{}) {
		t.Fatal("noncanonical base64url alias selected a page")
	}
}

func TestManagedReconcileCursorAuthenticatesExactDomainAndValidatesSignedPosition(t *testing.T) {
	fixture := newManagedReconcileCursorFixture()
	payload := append([]byte{1, 1}, managedConnectionCursorTestID(4)...)
	const domain = "scim-postgres/managed-connection-reconcile-next-page/v1\x00"
	sign := func(payload []byte, purpose string) string {
		binding, err := json.Marshal(struct {
			Scope         scim.ConnectionScope
			Version       uint64
			Mode          scim.ConnectionReconcileMode
			Limit         uint16
			Configuration string
			Limits        scim.Limits
		}{fixture.scope, fixture.selector.ExpectedVersion, fixture.selector.Mode, fixture.selector.Limit, fixture.configuration, fixture.limits})
		if err != nil {
			t.Fatal(err)
		}
		mac := hmac.New(sha256.New, fixture.key[:])
		_, _ = mac.Write([]byte(purpose))
		_, _ = mac.Write(binding)
		_, _ = mac.Write(payload)
		return base64.RawURLEncoding.EncodeToString(mac.Sum(append([]byte(nil), payload...)))
	}
	if sign(payload, domain) != fixture.encode(managedReconcilePosition{resourceType: "User", after: managedConnectionCursorTestID(4)}) {
		t.Fatal("continuation does not use its exact framed binding and domain")
	}
	for _, change := range []func([]byte){
		func(p []byte) { p[0] = 2 },
		func(p []byte) { p[1] = 3 },
		func(p []byte) { clear(p[2:]) },
		func(p []byte) { copy(p[2:], "AAAAAAAAAAAAAAAAAAAAAA") },
		func(p []byte) { p[len(p)-1] = 'B' },
	} {
		changed := append([]byte(nil), payload...)
		change(changed)
		if got, ok := fixture.decode(sign(changed, domain)); ok || got != (managedReconcilePosition{}) {
			t.Fatal("signed unsupported version, kind or invalid ID selected a page")
		}
	}
	for _, purpose := range []string{
		"scim-postgres/managed-connection-list-cursor/v1\x00",
		"scim-postgres/managed-connection-reconcile-original-outcome/v1\x00",
	} {
		if got, ok := fixture.decode(sign(payload, purpose)); ok || got != (managedReconcilePosition{}) {
			t.Fatal("sibling-purpose MAC selected a next page")
		}
	}
}

func FuzzManagedReconcileCursorClosedParser(f *testing.F) {
	fixture := newManagedReconcileCursorFixture()
	f.Add("")
	f.Add(fixture.encode(managedReconcilePosition{resourceType: "User", after: managedConnectionCursorTestID(4)}))
	f.Add(fixture.encode(managedReconcilePosition{resourceType: "Group"}))
	f.Add(fixture.encode(managedReconcilePosition{resourceType: "Group", after: managedConnectionCursorTestID(5)}))
	f.Add(strings.Repeat("x", 65537))
	f.Fuzz(func(t *testing.T, raw string) {
		position, ok := fixture.decode(raw)
		if !ok {
			if position != (managedReconcilePosition{}) {
				t.Fatal("rejected input disclosed a partial position")
			}
			return
		}
		if raw == "" {
			if position != (managedReconcilePosition{resourceType: "User"}) {
				t.Fatal("empty input did not select the initial User page")
			}
			return
		}
		if fixture.encode(position) != raw {
			t.Fatal("accepted input did not preserve an exact canonical continuation")
		}
	})
}
