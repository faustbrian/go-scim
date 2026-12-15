//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedReconcileProjectionUsesPersistedNativeETag(t *testing.T) {
	f, service := managedGroupCreateFixture(t)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "reconcile-native-version-provider", "reconcile-native-version-connection"))
	if err != nil {
		t.Fatal("create managed connection for native revision regression", err)
	}
	for _, test := range []struct {
		kind, table, body string
		operation         scim.Operation
	}{
		{"User", "users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"synthetic-reconcile-native-user"}`, scim.UserCreate},
		{"Group", "groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Synthetic reconciliation group"}`, scim.GroupCreate},
	} {
		t.Run(test.kind, func(t *testing.T) {
			request := scim.Request{Operation: test.operation, Credential: created.Bearer, IdempotencyKey: "reconcile-native-version-" + test.kind, ContentType: "application/scim+json", Body: []byte(test.body)}
			var response scim.Response
			var err error
			if test.kind == "User" {
				response, err = service.ExecuteManagedProvisioning(f.ctx, f.tenant, request)
			} else {
				response, err = service.ExecuteManagedAdmittedGroupCreate(f.ctx, f.tenant, request, scim.DefaultGroupMembers, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
			}
			if err != nil || response.Status != 201 {
				t.Fatal("actual standalone native resource create", err)
			}
			var id string
			if test.kind == "User" {
				id = parseNativeUser(t, response).ID
			} else {
				id = groupID(t, response)
			}
			scope := created.Connection.Scope()
			var command, persistedVersion string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT command_id,convert_from(resource,'UTF8')::jsonb->>'Version' FROM scim.`+test.table+` WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), id).Scan(&command, &persistedVersion); err != nil {
				t.Fatal("read only native command and persisted opaque version metadata", err)
			}
			if persistedVersion != string(response.ETag) || persistedVersion == `"`+command+`"` {
				t.Fatal("native standalone fixture did not preserve independently allocated ETag and command")
			}
			actor, view := managedReconcileProjectionAdmin(t, f, service)
			page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, created.Connection, test.kind, "", 128)
			if err != nil || len(page.resources) != 1 || page.resources[0].resourceID != id || page.resources[0].version != response.ETag {
				t.Fatal("reconciliation substituted the command correlation for the exact persisted native ETag", err)
			}
		})
	}
}

func TestManagedReconcileProjectionBoundedExactPartitionPages(t *testing.T) {
	f, service, record := newManagedReconcileProjectionFixture(t)
	actor, view := managedReconcileProjectionAdmin(t, f, service)
	scope := record.Scope()
	const first = "AAAAAAAAAAAAAAAAAAAABA"
	const second = "AAAAAAAAAAAAAAAAAAAABQ"
	const third = "AAAAAAAAAAAAAAAAAAAABg"
	firstUser := identity.UserID("local-reconcile-user-one")
	firstVersion := seedManagedReconcileProjection(t, f, scope, "User", first, firstUser, false)
	secondVersion := seedManagedReconcileProjection(t, f, scope, "User", second, "local-reconcile-user-two", true)
	thirdVersion := seedManagedReconcileProjection(t, f, scope, "User", third, "local-reconcile-user-three", false)
	groupVersion := seedManagedReconcileProjection(t, f, scope, "Group", first, "", false)
	deletedGroupVersion := seedManagedReconcileProjection(t, f, scope, "Group", second, "", true)

	// Identical SCIM IDs exist outside each dimension of the selected key.
	foreign := []scim.ConnectionScope{
		{TenantID: "tenant-a", OrganizationID: scope.OrganizationID, ProviderID: scope.ProviderID, ProviderConnectionID: scope.ProviderConnectionID},
		{TenantID: scope.TenantID, OrganizationID: "AAAAAAAAAAAAAAAAAAAACQ", ProviderID: scope.ProviderID, ProviderConnectionID: scope.ProviderConnectionID},
		{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: "other-provider", ProviderConnectionID: scope.ProviderConnectionID},
		{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: scope.ProviderID, ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAACw"},
	}
	for _, other := range foreign {
		seedManagedReconcileProjectionConnection(t, f, other)
		seedManagedReconcileProjection(t, f, other, "User", first, firstUser, true)
		seedManagedReconcileProjection(t, f, other, "Group", first, "", true)
	}

	page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 1)
	if err != nil || len(page.resources) != 1 || page.after != first || page.resources[0].resourceID != first || page.resources[0].userID != firstUser || page.resources[0].version != firstVersion.version || page.resources[0].deleted || page.resources[0].deletionCommand != "" {
		t.Fatal("first page lost the bounded exact native User projection", err)
	}
	page, err = service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", page.after, 1)
	if err != nil || len(page.resources) != 1 || page.after != second || page.resources[0].resourceID != second || page.resources[0].version != "" || page.resources[0].deletionCommand != secondVersion.command || !page.resources[0].deleted {
		t.Fatal("retained User tombstone lost its exact deletion command or fabricated an ETag", err)
	}
	page, err = service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", page.after, 1)
	if err != nil || len(page.resources) != 1 || page.after != "" || page.resources[0].resourceID != third || page.resources[0].version != thirdVersion.version {
		t.Fatal("terminal User page repeated or omitted the successor", err)
	}
	page, err = service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", third, 128)
	if err != nil || len(page.resources) != 0 || page.after != "" {
		t.Fatal("exhausted keyset did not return an empty terminal page", err)
	}
	page, err = service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "Group", "", 128)
	if err != nil || len(page.resources) != 2 || page.after != "" || page.resources[0].resourceID != first || page.resources[0].version != groupVersion.version || page.resources[0].userID != "" || page.resources[0].deleted || page.resources[0].deletionCommand != "" || page.resources[1].version != "" || page.resources[1].deletionCommand != deletedGroupVersion.command || !page.resources[1].deleted {
		t.Fatal("Group page inferred local linkage, omitted tombstones, or mixed a foreign partition", err)
	}
}

func TestManagedReconcileProjectionExactUserActivityEvidence(t *testing.T) {
	f, service, record := newManagedReconcileProjectionFixture(t)
	actor, view := managedReconcileProjectionAdmin(t, f, service)
	scope := record.Scope()
	const first, second, third, fourth = "AAAAAAAAAAAAAAAAAAAABA", "AAAAAAAAAAAAAAAAAAAABQ", "AAAAAAAAAAAAAAAAAAAABg", "AAAAAAAAAAAAAAAAAAAACA"
	firstRevision := seedManagedReconcileProjection(t, f, scope, "User", first, "local-active-user", false)
	secondRevision := seedManagedReconcileProjection(t, f, scope, "User", second, "local-inactive-user", false)
	thirdRevision := seedManagedReconcileProjection(t, f, scope, "User", third, "local-unknown-user", false)
	deletedRevision := seedManagedReconcileProjection(t, f, scope, "User", fourth, "local-deleted-user", true)
	setManagedReconcileProjectionAttributes(t, f, scope, "User", first, `{"active":true}`)
	setManagedReconcileProjectionAttributes(t, f, scope, "User", second, `{"active":false}`)
	seedManagedReconcileProjection(t, f, scope, "Group", first, "", false)
	setManagedReconcileProjectionAttributes(t, f, scope, "Group", first, `{"active":true}`)
	foreign := scope
	foreign.ProviderID = "other-provider"
	seedManagedReconcileProjectionConnection(t, f, foreign)
	seedManagedReconcileProjection(t, f, foreign, "User", first, "local-active-user", false)
	setManagedReconcileProjectionAttributes(t, f, foreign, "User", first, `{"active":"false"}`)

	page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 128)
	if err != nil || len(page.resources) != 4 || page.after != "" {
		t.Fatal("foreign malformed activity changed the exact selected User page", err)
	}
	if page.resources[0].resourceID != first || page.resources[0].version != firstRevision.version || page.resources[0].userActivity != managedReconcileUserActive {
		t.Fatal("exact stored true boolean did not preserve active evidence and its native ETag")
	}
	if page.resources[1].resourceID != second || page.resources[1].version != secondRevision.version || page.resources[1].userActivity != managedReconcileUserInactive {
		t.Fatal("exact stored false boolean did not preserve inactive evidence and its native ETag")
	}
	if page.resources[2].resourceID != third || page.resources[2].version != thirdRevision.version || page.resources[2].userActivity != managedReconcileUserActivityUnknown {
		t.Fatal("missing active was inferred as a boolean instead of remaining unknown")
	}
	if page.resources[3].resourceID != fourth || !page.resources[3].deleted || page.resources[3].version != "" || page.resources[3].deletionCommand != deletedRevision.command || page.resources[3].userActivity != managedReconcileUserActivityUnknown {
		t.Fatal("tombstone synthesized User activity or lost its exact deletion command")
	}
	groups, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "Group", "", 128)
	if err != nil || len(groups.resources) != 1 || groups.resources[0].userActivity != managedReconcileUserActivityUnknown || groups.resources[0].userID != "" {
		t.Fatal("Group convenience synthesized User activity or local User linkage", err)
	}
}

func TestManagedReconcileProjectionMalformedUserActivityReturnsNoPrefix(t *testing.T) {
	f, service, record := newManagedReconcileProjectionFixture(t)
	actor, view := managedReconcileProjectionAdmin(t, f, service)
	scope := record.Scope()
	const first, second = "AAAAAAAAAAAAAAAAAAAABA", "AAAAAAAAAAAAAAAAAAAABQ"
	seedManagedReconcileProjection(t, f, scope, "User", first, "local-prefix-user", false)
	seedManagedReconcileProjection(t, f, scope, "User", second, "local-malformed-user", false)
	setManagedReconcileProjectionAttributes(t, f, scope, "User", first, `{"active":true}`)
	for _, test := range []struct{ name, attributes string }{
		{"null active", `{"active":null}`},
		{"text active", `{"active":"false"}`},
		{"number active", `{"active":0}`},
		{"array active", `{"active":[]}`},
		{"object active", `{"active":{}}`},
		{"null attributes", `null`},
		{"array attributes", `[]`},
		{"scalar attributes", `"invalid"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			setManagedReconcileProjectionAttributes(t, f, scope, "User", second, test.attributes)
			page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 128)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || len(page.resources) != 0 || page.after != "" {
				t.Fatal("malformed closed User activity evidence disclosed a successful prefix", err)
			}
		})
	}
	t.Run("mismatched native payload ID", func(t *testing.T) {
		setManagedReconcileProjectionAttributes(t, f, scope, "User", second, `{"active":true}`)
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET resource=convert_to(jsonb_set(convert_from(resource,'UTF8')::jsonb,'{ID}',to_jsonb($6::text))::text,'UTF8') WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), second, first); err != nil {
			t.Fatal(err)
		}
		page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 128)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || len(page.resources) != 0 || page.after != "" {
			t.Fatal("mismatched canonical payload ID disclosed User activity", err)
		}
	})
}

func setManagedReconcileProjectionAttributes(t *testing.T, f *managedConnectionAdminFixture, scope scim.ConnectionScope, kind, id, attributes string) {
	t.Helper()
	table := "users"
	if kind == "Group" {
		table = "groups"
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.`+table+` SET resource=convert_to(jsonb_set(convert_from(resource,'UTF8')::jsonb,'{Attributes}',$6::jsonb)::text,'UTF8') WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), id, attributes); err != nil {
		t.Fatal("set exact synthetic persisted attribute evidence", err)
	}
}

func TestManagedReconcileProjectionRejectsUnprovenAndChangedAuthority(t *testing.T) {
	f, service, record := newManagedReconcileProjectionFixture(t)
	actor, view := managedReconcileProjectionAdmin(t, f, service)
	seedManagedReconcileProjection(t, f, record.Scope(), "User", "AAAAAAAAAAAAAAAAAAAABA", "local-reconcile-user-one", false)
	for _, test := range []struct {
		name  string
		scope scim.ConnectionScope
	}{
		{"tenant", scim.ConnectionScope{TenantID: "AAAAAAAAAAAAAAAAAAAACA", OrganizationID: record.Scope().OrganizationID, ProviderID: record.Scope().ProviderID, ProviderConnectionID: record.Scope().ProviderConnectionID}},
		{"organization", scim.ConnectionScope{TenantID: record.Scope().TenantID, OrganizationID: "AAAAAAAAAAAAAAAAAAAACQ", ProviderID: record.Scope().ProviderID, ProviderConnectionID: record.Scope().ProviderConnectionID}},
		{"provider", scim.ConnectionScope{TenantID: record.Scope().TenantID, OrganizationID: record.Scope().OrganizationID, ProviderID: "other-provider", ProviderConnectionID: record.Scope().ProviderConnectionID}},
	} {
		t.Run(test.name, func(t *testing.T) {
			forged, err := scim.NewConnectionRecord(test.scope, record.Mappings(), record.DeprovisionPolicy(), record.Version())
			if err != nil {
				t.Fatal(err)
			}
			page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, forged, "User", "", 1)
			if !isManagedReadForbidden(err) || len(page.resources) != 0 || page.after != "" {
				t.Fatal("caller-filled record became partition authority", err)
			}
		})
	}
	if page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, managedAdmin{}, view, record, "User", "", 1); !isManagedReadForbidden(err) || len(page.resources) != 0 {
		t.Fatal("zero administrator became authority", err)
	}
	if page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, organization.View{}, record, "User", "", 1); !isManagedReadForbidden(err) || len(page.resources) != 0 {
		t.Fatal("zero organization view became authority", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, string(record.Scope().TenantID), string(record.Scope().OrganizationID), string(record.Scope().ProviderID), string(record.Scope().ProviderConnectionID)); err != nil {
		t.Fatal(err)
	}
	if page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 1); !isManagedReadForbidden(err) || len(page.resources) != 0 {
		t.Fatal("changed primary connection accepted a stale record", err)
	}
	record, err := service.ConnectionGet(f.ctx, ConnectionGetRequest{Authentication: f.admin, ConnectionID: record.Scope().ProviderConnectionID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)); err != nil {
		t.Fatal(err)
	}
	if page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 1); !isManagedReadForbidden(err) || len(page.resources) != 0 || page.after != "" {
		t.Fatal("demoted administrator retained projection access", err)
	}
}

func TestManagedReconcileProjectionMalformedNativeRevisionReturnsNoPrefix(t *testing.T) {
	f, service, record := newManagedReconcileProjectionFixture(t)
	actor, view := managedReconcileProjectionAdmin(t, f, service)
	seedManagedReconcileProjection(t, f, record.Scope(), "User", "AAAAAAAAAAAAAAAAAAAABA", "local-reconcile-user-one", false)
	seedManagedReconcileProjection(t, f, record.Scope(), "User", "AAAAAAAAAAAAAAAAAAAABQ", "local-reconcile-user-two", true)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET command_id='BBBBBBBBBBBBBBBBBBBBBB' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id='AAAAAAAAAAAAAAAAAAAABQ'`, string(record.Scope().TenantID), string(record.Scope().OrganizationID), string(record.Scope().ProviderID), string(record.Scope().ProviderConnectionID)); err != nil {
		t.Fatal(err)
	}
	page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 128)
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || len(page.resources) != 0 || page.after != "" {
		t.Fatal("malformed native revision disclosed a successful prefix", err)
	}
}

func TestManagedReconcileProjectionInvalidPersistedETagReturnsNoPrefix(t *testing.T) {
	f, service, record := newManagedReconcileProjectionFixture(t)
	actor, view := managedReconcileProjectionAdmin(t, f, service)
	seedManagedReconcileProjection(t, f, record.Scope(), "User", "AAAAAAAAAAAAAAAAAAAABA", "local-reconcile-user-one", false)
	seedManagedReconcileProjection(t, f, record.Scope(), "User", "AAAAAAAAAAAAAAAAAAAABQ", "local-reconcile-user-two", false)
	longVersion, err := json.Marshal(scim.Resource{Version: scim.Version(`"` + strings.Repeat("x", 130000) + `"`)})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		wire []byte
	}{
		{"missing version", []byte("{}")},
		{"overlong opaque version", longVersion},
		{"invalid JSON", []byte("{")},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET resource=$5 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id='AAAAAAAAAAAAAAAAAAAABQ'`, string(record.Scope().TenantID), string(record.Scope().OrganizationID), string(record.Scope().ProviderID), string(record.Scope().ProviderConnectionID), test.wire); err != nil {
				t.Fatal(err)
			}
			page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 128)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || len(page.resources) != 0 || page.after != "" {
				t.Fatal("invalid persisted ETag exposed a successful prefix or command fallback", err)
			}
		})
	}
}

func TestManagedReconcileProjectionInputAndCancellationReturnNoPage(t *testing.T) {
	f, service, record := newManagedReconcileProjectionFixture(t)
	actor, view := managedReconcileProjectionAdmin(t, f, service)
	for _, test := range []struct {
		kind, after string
		limit       int
	}{
		{"User", "", 0}, {"User", "", 129}, {"User", "invalid", 1}, {"Other", "", 1},
	} {
		page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, test.kind, test.after, test.limit)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || len(page.resources) != 0 || page.after != "" {
			t.Fatal("invalid bounded input disclosed a partial page", err)
		}
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	page, err := service.readManagedReconcileProjectionPage(ctx, f.admin, actor, view, record, "User", "", 1)
	if !errors.Is(err, context.Canceled) || len(page.resources) != 0 || page.after != "" {
		t.Fatal("cancelled projection read did not return its context error without a page", err)
	}
}

func TestManagedReconcileProjectionRechecksAuthorityBeforeDisclosure(t *testing.T) {
	for _, change := range []string{"membership", "session", "connection"} {
		t.Run(change, func(t *testing.T) {
			f, service, record := newManagedReconcileProjectionFixture(t)
			actor, view := managedReconcileProjectionAdmin(t, f, service)
			seedManagedReconcileProjection(t, f, record.Scope(), "User", "AAAAAAAAAAAAAAAAAAAABA", "local-reconcile-user-one", false)
			changed := false
			service.config.Authorization = configuredPolicy(func(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
				if !changed {
					changed = true
					var err error
					switch change {
					case "membership":
						_, err = f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor))
					case "session":
						_, err = f.pool.Raw().Exec(f.ctx, `UPDATE scim_admin_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(f.tenant), actor.spec.SessionID)
					case "connection":
						_, err = f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, string(record.Scope().TenantID), string(record.Scope().OrganizationID), string(record.Scope().ProviderID), string(record.Scope().ProviderConnectionID))
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				return authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision}, nil
			})
			page, err := service.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, "User", "", 1)
			if !changed || !isManagedReadForbidden(err) || len(page.resources) != 0 || page.after != "" {
				t.Fatal("authority withdrawn during the initial decision disclosed projection data", err)
			}
		})
	}
}

func newManagedReconcileProjectionFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, scim.ConnectionRecord) {
	t.Helper()
	f := newManagedConnectionAdminFixture(t)
	installManagedConnectionFixtureMigration(t, f.nativeFixture)
	history, err := (GroupsMigrationSource{Base: ManagedConnectionsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42}, Version: 43}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal(err)
	}
	seedManagedReadBinding(t, f, "AAAAAAAAAAAAAAAAAAAABw", "AAAAAAAAAAAAAAAAAAAACA")
	policy := configuredPolicy(func(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision}, nil
	})
	service, err := NewManagedConnectionService(f.pool, ManagedConnectionServiceConfig{Sessions: f.sessions, Authorization: policy, PolicyVersion: 1, MaximumDuration: 3 * time.Second, CursorKey: [32]byte{76}, Limits: f.config.Limits})
	if err != nil {
		t.Fatal(err)
	}
	record, err := service.ConnectionGet(f.ctx, ConnectionGetRequest{Authentication: f.admin, ConnectionID: "AAAAAAAAAAAAAAAAAAAABw"})
	if err != nil {
		t.Fatal(err)
	}
	return f, service, record
}

func managedReconcileProjectionAdmin(t *testing.T, f *managedConnectionAdminFixture, s *ManagedConnectionService) (managedAdmin, organization.View) {
	t.Helper()
	actor, err := s.authenticateManagedAdmin(f.ctx, f.admin)
	if err != nil {
		t.Fatal(err)
	}
	view, err := s.authorizeManagedAdmin(f.ctx, actor, f.organization, "org:scim-read")
	if err != nil {
		t.Fatal(err)
	}
	return actor, view
}

func seedManagedReconcileProjectionConnection(t *testing.T, f *managedConnectionAdminFixture, scope scim.ConnectionScope) {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version) VALUES($1,$2::text,'reconcile-'||md5($2::text),'Synthetic reconciliation organization','active',1,1,1,1) ON CONFLICT DO NOTHING`, string(scope.TenantID), string(scope.OrganizationID)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest) VALUES($1,$2,$3,$4,'synthetic',sha256('synthetic credential'),sha256('synthetic profile'),1,'active',clock_timestamp()+interval '1 hour',1,1,$5,sha256('synthetic effect'))`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), string(command)); err != nil {
		t.Fatal(err)
	}
}

type managedReconcileFixtureRevision struct {
	version scim.Version
	command identity.CommandID
}

func seedManagedReconcileProjection(t *testing.T, f *managedConnectionAdminFixture, scope scim.ConnectionScope, kind, id string, local identity.UserID, deleted bool) managedReconcileFixtureRevision {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	versionID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	version := scim.Version(`"` + string(versionID) + `"`)
	var deletedAt *time.Time
	at := time.Now().UTC().Truncate(time.Microsecond)
	wire, err := json.Marshal(scim.Resource{ID: id, Version: version, CreatedAt: at, LastModified: at, Schemas: []string{"urn:ietf:params:scim:schemas:core:2.0:" + kind}, Attributes: map[string]any{"displayName": "Synthetic reconciliation projection"}})
	if err != nil {
		t.Fatal(err)
	}
	if deleted {
		at := time.Now().UTC()
		deletedAt = &at
		wire = []byte("null")
		version = ""
	}
	args := []any{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), id, wire, string(command), deletedAt}
	if kind == "Group" {
		_, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.groups(tenant_id,organization_id,provider_id,connection_id,resource_id,resource,command_id,effect_digest,generation,deleted_at) VALUES($1,$2,$3,$4,$5,$6,$7,sha256('synthetic effect'),7,$8)`, args...)
	} else {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1) ON CONFLICT DO NOTHING`, string(scope.TenantID), string(local)); err != nil {
			t.Fatal(err)
		}
		args = append(args, string(local))
		_, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.users(tenant_id,organization_id,provider_id,connection_id,resource_id,resource,command_id,effect_digest,generation,deleted_at,user_id,username_key,username_digest,external_id) VALUES($1,$2,$3,$4,$5::text,$6,$7,sha256('synthetic effect'),7,$8,$9,$5::text,sha256(convert_to($5::text,'UTF8')),'')`, args...)
	}
	if err != nil {
		t.Fatal(err)
	}
	return managedReconcileFixtureRevision{version: version, command: command}
}
