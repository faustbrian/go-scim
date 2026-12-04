//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	audit "github.com/faustbrian/go-audit"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedUserReplaceDeactivationWithdrawsOnlyItsCurrentSource(t *testing.T) {
	for _, scenario := range []struct {
		name          string
		selected      bool
		otherSource   bool
		memberLives   bool
		priorInactive bool
	}{
		{name: "last-source", selected: true},
		{name: "another-connection", selected: true, otherSource: true, memberLives: true},
		{name: "independent-local-member", memberLives: true},
		{name: "existing-inactive-projection", selected: true, priorInactive: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newManagedUserDeactivationFixture(t)
			wantGeneration := 2
			if scenario.priorInactive {
				prior, err := f.service.ExecuteManagedAdmittedPatch(f.admin.ctx, f.admin.tenant, f.request, f.admit(t))
				if err != nil || prior.Status != 200 {
					t.Fatal("an independently held membership can have an inactive projection", err)
				}
				activity := parseNativeUser(t, prior).Active
				if activity == nil || *activity {
					t.Fatal("prepare the inactive projection before attaching the isolated source fixture")
				}
				f.request.IfMatch = prior.ETag
				wantGeneration++
			}
			f.request.Operation = scim.UserReplace
			f.request.Body = []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-replacement-person","active":false}`)
			if scenario.selected {
				seedManagedWithdrawalGrant(t, f.admin, f.userID, string(f.scope.ProviderID), string(f.scope.ProviderConnectionID), f.request.ResourceID)
			}
			if scenario.otherSource {
				seedManagedWithdrawalGrant(t, f.admin, f.userID, string(f.scope.ProviderID), "other-connection", "other-resource")
			}
			membershipBefore := f.membershipSnapshot(t)

			deactivated, err := f.service.ExecuteManagedAdmittedReplace(f.admin.ctx, f.admin.tenant, f.request, f.admit(t))
			if err != nil || deactivated.Status != 200 {
				t.Fatalf("explicit inactive full Replace must succeed: status=%d err=%v", deactivated.Status, err)
			}
			user := parseNativeUser(t, deactivated)
			if user.ID != f.request.ResourceID || user.Active == nil || *user.Active || user.UserName != "managed-replacement-person" || user.Meta.Created != parseNativeUser(t, f.created).Meta.Created {
				t.Fatal("inactive Replace must retain resource identity and creation time while replacing the supplied writable fields")
			}
			strongVersion := strings.HasPrefix(string(deactivated.ETag), `"`) && strings.HasSuffix(string(deactivated.ETag), `"`)
			if deactivated.ETag == f.request.IfMatch || !strongVersion || deactivated.ContentType != "application/scim+json" || deactivated.Location != f.created.Location {
				t.Fatal("inactive Replace must return the ordinary representation with an advanced strong ETag")
			}
			read, err := f.service.ExecuteManagedProvisioning(f.admin.ctx, f.admin.tenant, scim.Request{Operation: scim.UserGet, Credential: f.request.Credential, ResourceID: f.request.ResourceID})
			if err != nil || read.Status != 200 || read.ETag != deactivated.ETag || !bytes.Equal(read.Body, deactivated.Body) {
				t.Fatal("inactive Replace must leave its complete projection readable rather than tombstoned", err)
			}

			var active bool
			var memberAuthority string
			if err := f.admin.pool.Raw().QueryRow(f.admin.ctx, `SELECT state='active',authorization_version::text FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.admin.tenant), string(f.scope.OrganizationID), f.userID).Scan(&active, &memberAuthority); err != nil || active != scenario.memberLives {
				t.Fatal("inactive Replace must remove only the last directory-owned membership and preserve independent membership", err)
			}
			wantAuthority := "1"
			if !scenario.memberLives {
				wantAuthority = "2"
			}
			if memberAuthority != wantAuthority || f.authorityVersion(t) != wantAuthority {
				t.Fatal("only final-source withdrawal may advance exact organization membership authority")
			}
			if scenario.selected {
				var version string
				if err := f.admin.pool.Raw().QueryRow(f.admin.ctx, `SELECT active,version::text FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=1 AND provider_id=$4 AND connection_id=$5 AND resource_id=$6`, string(f.admin.tenant), string(f.scope.OrganizationID), f.userID, string(f.scope.ProviderID), string(f.scope.ProviderConnectionID), f.request.ResourceID).Scan(&active, &version); err != nil || active || version != "2" {
					t.Fatal("inactive Replace must retire exactly its actual current source contribution once", err)
				}
			} else if f.membershipSnapshot(t) != membershipBefore {
				t.Fatal("inactive Replace must leave independent local membership and organization state unchanged")
			}
			if scenario.otherSource {
				if err := f.admin.pool.Raw().QueryRow(f.admin.ctx, `SELECT active AND version=1 FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=1 AND provider_id=$4 AND connection_id='other-connection' AND resource_id='other-resource'`, string(f.admin.tenant), string(f.scope.OrganizationID), f.userID, string(f.scope.ProviderID)).Scan(&active); err != nil || !active {
					t.Fatal("another connection under the same provider must retain its original source contribution", err)
				}
			}
			f.assertGlobalUserActive(t)

			beforeReplay := f.snapshot(t)
			var formatted bytes.Buffer
			if err := json.Indent(&formatted, f.request.Body, "", "  "); err != nil {
				t.Fatal(err)
			}
			retry := f.request
			retry.Body = formatted.Bytes()
			replayed, err := f.service.ExecuteManagedAdmittedReplace(f.admin.ctx, f.admin.tenant, retry, f.admit(t))
			if err != nil || replayed.Status != deactivated.Status || replayed.ContentType != deactivated.ContentType || replayed.ETag != deactivated.ETag || replayed.Location != deactivated.Location || !bytes.Equal(replayed.Body, deactivated.Body) || f.snapshot(t) != beforeReplay {
				t.Fatal("equivalent headerless Replace replay with the original If-Match must return the original response without another durable effect", err)
			}
			var generation, commands, mappings, audits, events int
			if err := f.admin.pool.Raw().QueryRow(f.admin.ctx, `SELECT s.generation,
 (SELECT count(*) FROM identity.commands c WHERE c.tenant_id=$1 AND c.purpose=$6 AND c.state='committed'),
 (SELECT count(*) FROM identity.request_key_mappings m WHERE m.tenant_id=$1 AND m.route_id=$6),
 (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=decode(translate(s.command_id,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM public.identity_outbox_bindings o WHERE o.command_id=decode(translate(s.command_id,'-_','+/')||'==','base64'))
FROM scim.users s WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5 AND deleted_at IS NULL`, string(f.admin.tenant), string(f.scope.OrganizationID), string(f.scope.ProviderID), string(f.scope.ProviderConnectionID), f.request.ResourceID, string(scim.UserReplace)).Scan(&generation, &commands, &mappings, &audits, &events); err != nil || generation != wantGeneration || commands != 1 || mappings != 1 || audits != 1 || events != 1 {
				t.Fatal("original Replace and replay must retain one projection generation, committed command, request mapping, audit and event", err)
			}
			if scenario.priorInactive {
				settled := f.membershipSnapshot(t)
				fresh := f.request
				fresh.IfMatch = deactivated.ETag
				response, err := f.service.ExecuteManagedAdmittedReplace(f.admin.ctx, f.admin.tenant, fresh, f.admit(t))
				if err != nil || response.Status != 200 || response.ETag == deactivated.ETag || f.membershipSnapshot(t) != settled {
					t.Fatal("a fresh Replace with no remaining exact source must not withdraw again", err)
				}
			}

			if scenario.name == "last-source" {
				membershipAfter := f.membershipSnapshot(t)
				version := deactivated.ETag
				for _, activity := range []struct {
					name string
					body string
				}{
					{name: "reactivated", body: `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-replacement-person","active":true}`},
					{name: "omitted", body: `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-replacement-person"}`},
				} {
					request := f.request
					request.IfMatch, request.Body = version, []byte(activity.body)
					response, err := f.service.ExecuteManagedAdmittedReplace(f.admin.ctx, f.admin.tenant, request, f.admit(t))
					if err != nil || response.Status != 200 || f.membershipSnapshot(t) != membershipAfter {
						t.Fatal("active:true or omitted active in a later full Replace must not infer a membership regrant", activity.name, err)
					}
					projection := parseNativeUser(t, response)
					if activity.name == "omitted" {
						if projection.Active != nil {
							t.Fatal("full Replace must remove omitted active rather than retaining the previous value")
						}
					} else if projection.Active == nil || !*projection.Active {
						t.Fatal("reactivation must remain an ordinary active:true projection update")
					}
					version = response.ETag
					f.assertGlobalUserActive(t)
				}
			}
		})
	}
}

func TestManagedUserReplaceOmittedActivePreservesCurrentSource(t *testing.T) {
	f := newManagedUserDeactivationFixture(t)
	seedManagedWithdrawalGrant(t, f.admin, f.userID, string(f.scope.ProviderID), string(f.scope.ProviderConnectionID), f.request.ResourceID)
	f.request.Operation = scim.UserReplace
	f.request.Body = []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-replacement-person"}`)
	before := f.membershipSnapshot(t)

	replaced, err := f.service.ExecuteManagedAdmittedReplace(f.admin.ctx, f.admin.tenant, f.request, f.admit(t))
	if err != nil || replaced.Status != 200 || parseNativeUser(t, replaced).Active != nil || f.membershipSnapshot(t) != before {
		t.Fatal("omitted active in a full Replace must remain absent without withdrawing the live membership source", err)
	}
	f.assertGlobalUserActive(t)
}

func TestManagedUserReplaceDeactivationRollsBackProjectionAndWithdrawalTogether(t *testing.T) {
	f := newManagedUserDeactivationFixture(t)
	seedManagedWithdrawalGrant(t, f.admin, f.userID, string(f.scope.ProviderID), string(f.scope.ProviderConnectionID), f.request.ResourceID)
	f.request.Operation = scim.UserReplace
	f.request.Body = []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-replacement-person","active":false}`)
	before := f.snapshot(t)
	if _, err := f.admin.pool.Raw().Exec(f.admin.ctx, `CREATE FUNCTION scim.fixture_replace_deactivation_outbox_fault() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
 IF EXISTS (SELECT 1 FROM scim.users WHERE deleted_at IS NULL AND generation=2 AND convert_from(resource,'UTF8')::jsonb->'Attributes'->'active'='false'::jsonb)
  AND EXISTS (SELECT 1 FROM organization.directory_membership_grants WHERE version=2 AND NOT active) THEN
  RAISE EXCEPTION 'owned managed Replace deactivation outbox fault';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER fixture_replace_deactivation_outbox_fault BEFORE INSERT ON public.outbox_messages
FOR EACH ROW EXECUTE FUNCTION scim.fixture_replace_deactivation_outbox_fault()`); err != nil {
		t.Fatal("install the isolated outbox failure after both provisional effects", err)
	}

	failed, err := f.service.ExecuteManagedAdmittedReplace(f.admin.ctx, f.admin.tenant, f.request, f.admit(t))
	unchanged := f.snapshot(t) == before
	if protocolStatus(err) != 503 || failed.Status != 0 || !unchanged {
		t.Fatalf("outbox failure must roll back projection, membership source and authority together: response=%d protocol=%d unchanged=%v err=%v", failed.Status, protocolStatus(err), unchanged, err)
	}
	if _, err := f.admin.pool.Raw().Exec(f.admin.ctx, `DROP TRIGGER fixture_replace_deactivation_outbox_fault ON public.outbox_messages;
DROP FUNCTION scim.fixture_replace_deactivation_outbox_fault()`); err != nil {
		t.Fatal("remove only the test-owned outbox failure before exact replay", err)
	}
	retried, err := f.service.ExecuteManagedAdmittedReplace(f.admin.ctx, f.admin.tenant, f.request, f.admit(t))
	if protocolStatus(err) != 503 || retried.Status != 0 || f.snapshot(t) != before {
		t.Fatal("exact replay of the terminal rollback must not reopen Replace or apply a partial effect", err)
	}
	var failures int
	if err := f.admin.pool.Raw().QueryRow(f.admin.ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action=$2 AND subject_id=$3 AND outcome=$4`, string(f.admin.tenant), string(scim.UserReplace), f.request.ResourceID, int16(audit.OutcomeFailed)).Scan(&failures); err != nil || failures != 1 {
		t.Fatal("the original rolled-back Replace must retain only one failure audit", failures, err)
	}
	f.assertGlobalUserActive(t)
}
