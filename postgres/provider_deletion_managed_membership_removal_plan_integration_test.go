//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The policy and preparation statements supply only retained SCIM facts. These
// synthetic warm local measurements do not establish organization contribution
// authority, current operator/deletion authority, contention or command latency.
func TestSSOProviderDeletionManagedMembershipRemovalPolicyRepresentativePlans(t *testing.T) {
	const tenant = "AAAAAAAAAAAAAAAAAAAACA"
	const foreign = "AAAAAAAAAAAAAAAAAAAADA"
	const dense = "AAAAAAAAAAAAAAAAAAAACQ"
	const sparse = "AAAAAAAAAAAAAAAAAAAACg"
	const provider = "membership-removal-provider"
	f := newNativeFixture(t, identity.TenantID(tenant), identity.TenantID(foreign))
	installManagedConnectionFixtureMigration(t, f)
	installSSOProviderConnectionAdmissionFenceFixture(t, f)
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE membership_removal_plan_fixture AS
 SELECT n,CASE WHEN n<=8001 THEN $1 ELSE $2 END::text tenant_id,
 CASE WHEN n<=8000 THEN $3 WHEN n=8001 THEN $4 ELSE
 translate(rtrim(encode(decode(md5('membership-removal-org-'||(n%20)),'hex'),'base64'),'='),'+/','-_') END::text organization_id,
 translate(rtrim(encode(decode(md5('membership-removal-connection-'||n),'hex'),'base64'),'='),'+/','-_') connection_id,
 translate(rtrim(encode(decode(md5('membership-removal-command-'||n),'hex'),'base64'),'='),'+/','-_') command_id,
 translate(rtrim(encode(decode(md5('membership-removal-user-'||n),'hex'),'base64'),'='),'+/','-_') user_id,
 translate(rtrim(encode(decode(md5('membership-removal-resource-'||n),'hex'),'base64'),'='),'+/','-_') resource_id
 FROM generate_series(1,10001) n`, tenant, foreign, dense, sparse); err != nil {
		t.Fatal("populate native key distribution", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.organizations
 (tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 SELECT DISTINCT tenant_id,organization_id,'membership-removal-'||md5(organization_id),'Membership removal plans','active',1,1,1,1
 FROM membership_removal_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,$1,connection_id,'synthetic-credential',sha256('synthetic credential'),sha256('synthetic configuration'),7,'revoked',clock_timestamp()+interval '1 hour',1,1,command_id,sha256('synthetic effect')
 FROM membership_removal_plan_fixture`, provider); err != nil {
		t.Fatal("populate retained revoked connections", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT tenant_id,organization_id,$1,connection_id,$2,'remove-membership' FROM membership_removal_plan_fixture`, provider, []byte(`[{"source":"userName","target":"scim_user_name","writable":true}]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant_id,user_id,'active',1 FROM membership_removal_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.users
 (tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest,generation,deleted_at)
 SELECT u.tenant_id,u.organization_id,$1,c.connection_id,u.resource_id,u.user_id,'membership-removal-'||u.n,
 sha256(convert_to('membership-removal-'||u.n,'UTF8')),'',convert_to('synthetic retained resource','UTF8'),u.command_id,sha256('synthetic effect'),3,
 CASE WHEN u.n=2 THEN '2026-01-01T00:00:00Z'::timestamptz END
 FROM membership_removal_plan_fixture u JOIN membership_removal_plan_fixture c ON c.n=CASE WHEN u.n<=8000 THEN 1 ELSE u.n END`, provider); err != nil {
		t.Fatal("populate dense retained Users and sparse/foreign scopes", err)
	}
	// A coherent active provider source has its own revoked managed connection
	// and native User; it is not simulated by weakening a retained tombstone.
	for _, statement := range []string{
		`INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,'membership-noise-1','AAAAAAAAAAAAAAAAAAAABQ','synthetic-credential',sha256('synthetic credential'),sha256('synthetic configuration'),7,'revoked',clock_timestamp()+interval '1 hour',1,1,
 translate(rtrim(encode(decode(md5('membership-active-command'),'hex'),'base64'),'='),'+/','-_'),sha256('synthetic effect')
 FROM membership_removal_plan_fixture WHERE n=1`,
		`INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT tenant_id,organization_id,'membership-noise-1','AAAAAAAAAAAAAAAAAAAABQ',convert_to('[]','UTF8'),'remove-membership'
 FROM membership_removal_plan_fixture WHERE n=1`,
		`INSERT INTO scim.users
 (tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest,generation)
 SELECT tenant_id,organization_id,'membership-noise-1','AAAAAAAAAAAAAAAAAAAABQ',resource_id,user_id,'active-source-user',sha256('active-source-user'),'',convert_to('synthetic retained resource','UTF8'),
 translate(rtrim(encode(decode(md5('membership-active-user-command'),'hex'),'base64'),'='),'+/','-_'),sha256('synthetic effect'),3
 FROM membership_removal_plan_fixture WHERE n=1`,
	} {
		if _, err := connection.Exec(f.ctx, statement); err != nil {
			t.Fatal("populate ordinary active provider source partition", err)
		}
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.provider_role_sources
 (tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT $1,$2,'membership-noise-'||n,1,1,true FROM generate_series(1,2048) n`, tenant, dense); err != nil {
		t.Fatal(err)
	}
	cascade := bytes.Repeat([]byte{0x61}, 16)
	if _, err := connection.Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion(tenant_id,organization_id,$1,1,1,$2)
 FROM (SELECT DISTINCT tenant_id,organization_id FROM membership_removal_plan_fixture) scopes`, provider, cascade); err != nil {
		t.Fatal("retain native source tombstones after connection admission", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.managed_connections; ANALYZE scim.users; ANALYZE organization.provider_role_sources`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var connections, managed, users, sources int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_schema,table_name,ordinal_position)
 FROM information_schema.columns WHERE (table_schema='scim' AND table_name IN ('connections','managed_connections','users')) OR (table_schema='organization' AND table_name='provider_role_sources')),
 (SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE (schemaname='scim' AND tablename IN ('connections','managed_connections','users')) OR (schemaname='organization' AND tablename='provider_role_sources')),
 (SELECT count(*) FROM scim.connections),(SELECT count(*) FROM scim.managed_connections),
 (SELECT count(*) FROM scim.users),(SELECT count(*) FROM organization.provider_role_sources)`).Scan(&engine, &columns, &indexes, &connections, &managed, &users, &sources); err != nil {
		t.Fatal(err)
	}
	if connections != 10003 || managed != 10002 || users != 10002 || sources != 2070 {
		t.Fatalf("unexpected native corpus: connections=%d managed=%d users=%d sources=%d", connections, managed, users, sources)
	}
	t.Logf("isolated %s; connections=%d managed=%d users=%d sources=%d; dense selected connection=8000 Users, sparse selected connection=one User, foreign tenant=2000 Users across 20 organizations; one retained User tombstone; fresh stats, normal planner, warm serial client, no concurrent load; columns=%s; indexes=%s", engine, connections, managed, users, sources, columns, indexes)
	oids := []uint32{25, 25, 25, 25, 25, 25, 25, 25, 17}
	for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
		description, err := connection.PgConn().Prepare(f.ctx, "", prefix+ssoProviderManagedMembershipRemovalSQL, oids)
		if err != nil || !slices.Equal(description.ParamOIDs, oids) {
			t.Fatal("prepare actual Work text versions and bytea cascade", err)
		}
	}
	t.Logf("actual policy SQL=%s; Work Go bindings=string x8,[]byte; OIDs=%v; binary formats; connection version=7, native User generation=3", ssoProviderManagedMembershipRemovalSQL, oids)
	argsAt := func(n int) []any {
		t.Helper()
		var selectedTenant, org, id, resource, user string
		if err := connection.QueryRow(f.ctx, `SELECT u.tenant_id,u.organization_id,c.connection_id,u.resource_id,u.user_id
 FROM membership_removal_plan_fixture u JOIN membership_removal_plan_fixture c ON c.n=CASE WHEN u.n<=8000 THEN 1 ELSE u.n END WHERE u.n=$1`, n).Scan(&selectedTenant, &org, &id, &resource, &user); err != nil {
			t.Fatal(err)
		}
		return []any{selectedTenant, org, provider, id, resource, user, "7", "3", cascade}
	}
	denseArgs := argsAt(1)
	activeSourceArgs := slices.Clone(denseArgs)
	activeSourceArgs[2], activeSourceArgs[3] = "membership-noise-1", "AAAAAAAAAAAAAAAAAAAABQ"
	cases := []struct {
		name, state string
		args        []any
		returned    int
	}{
		{name: "dense-hit", args: denseArgs, returned: 1},
		{name: "sparse-hit", args: argsAt(8001), returned: 1},
		{name: "foreign-scope-exact-hit", args: argsAt(8002), returned: 1},
		{name: "retained-user-tombstone", args: argsAt(2), returned: 1},
		{name: "active-provider-source", args: activeSourceArgs},
		{name: "active-connection", state: "active", args: denseArgs},
		{name: "deleted-connection", state: "deleted", args: denseArgs},
	}
	for _, mismatch := range []struct {
		name  string
		index int
		value any
	}{
		{"missing-resource", 4, "absent-resource"}, {"wrong-user", 5, "absent-user"},
		{"foreign-tenant", 0, foreign}, {"foreign-organization", 1, sparse},
		{"foreign-provider", 2, "missing-provider"}, {"foreign-connection", 3, "AAAAAAAAAAAAAAAAAAAABQ"},
		{"stale-connection-version", 6, "6"}, {"stale-user-generation", 7, "2"},
		{"foreign-cascade", 8, bytes.Repeat([]byte{0x62}, 16)},
	} {
		args := slices.Clone(denseArgs)
		args[mismatch.index] = mismatch.value
		cases = append(cases, struct {
			name, state string
			args        []any
			returned    int
		}{name: mismatch.name, args: args})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			targetScope := SSOProviderDeletionManagedMembershipTargetScope{
				Scope: scim.ConnectionScope{TenantID: identity.TenantID(tc.args[0].(string)), OrganizationID: organization.ID(tc.args[1].(string)),
					ProviderID: scim.ProviderID(tc.args[2].(string)), ProviderConnectionID: scim.ConnectionID(tc.args[3].(string))},
				ResourceID: tc.args[4].(string), UserID: identity.UserID(tc.args[5].(string)),
				CascadeID: identity.CascadeID(base64.RawURLEncoding.EncodeToString(tc.args[8].([]byte))),
			}
			targetArgs := targetScope.args()
			targetDescription, err := connection.Prepare(f.ctx, "", ssoProviderManagedMembershipTargetSQL)
			if err != nil || !slices.Equal(targetDescription.ParamOIDs, []uint32{25, 25, 25, 25, 25, 25, 17}) {
				t.Fatal("describe actual Raw pgx target scalar types", err)
			}
			var targetBindings pgx.ExtendedQueryBuilder
			if err := targetBindings.Build(connection.TypeMap(), targetDescription, targetArgs); err != nil {
				t.Fatal("encode actual detached target scope arguments", err)
			}
			targetRows := func(statement string) pgx.Rows {
				return pgx.RowsFromResultReader(connection.TypeMap(), connection.PgConn().ExecParams(f.ctx, statement,
					targetBindings.ParamValues, targetDescription.ParamOIDs, targetBindings.ParamFormats, nil))
			}
			// Preparation has no expected-version inputs. Its materially distinct
			// hit/miss classes are already represented by the other corpus cases.
			measureTarget := tc.name != "stale-connection-version" && tc.name != "stale-user-generation"
			codecs := pgtype.NewMap()
			values, formats := make([][]byte, len(tc.args)), make([]int16, len(tc.args))
			for i, value := range tc.args {
				if i < 8 {
					if _, ok := value.(string); !ok {
						t.Fatalf("Work binding %d is %T, want text string", i+1, value)
					}
				} else if _, ok := value.([]byte); !ok {
					t.Fatalf("Work cascade binding is %T, want []byte", value)
				}
				formats[i] = pgtype.BinaryFormatCode
				var err error
				values[i], err = codecs.Encode(oids[i], formats[i], value, make([]byte, 0))
				if err != nil {
					t.Fatal("encode real Work policy binding", err)
				}
			}
			var samples [3]time.Duration
			var targetSamples [3]time.Duration
			for sample := range samples {
				tx, err := connection.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = tx.Rollback(f.ctx) })
				if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
					t.Fatal(err)
				}
				if tc.state != "" {
					if tag, err := tx.Exec(f.ctx, `UPDATE scim.connections SET state=$5 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, append(slices.Clone(tc.args[:4]), tc.state)...); err != nil || tag.RowsAffected() != 1 {
						t.Fatal("set bounded connection-state partition", err)
					}
				}
				if sample == 0 {
					result := connection.PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+ssoProviderManagedMembershipRemovalSQL, values, oids, formats, nil).Read()
					if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
						t.Fatal("explain exact retained-policy SQL", result.Err)
					}
					plan := parseBulkQueryPlan(t, result.Rows[0][0])
					examined := assertManagedMembershipRemovalPolicyPlan(t, plan.Plan)
					t.Logf("returned=%d; examined by relation=%v; server=%.3fms; plan=%s", tc.returned, examined, plan.ExecutionMS, result.Rows[0][0])
				}
				started := time.Now()
				result := connection.PgConn().ExecParams(f.ctx, ssoProviderManagedMembershipRemovalSQL, values, oids, formats, nil).Read()
				samples[sample] = time.Since(started)
				if result.Err != nil || len(result.Rows) != tc.returned {
					t.Fatal("policy returned wrong exact cardinality", len(result.Rows), tc.returned, result.Err)
				}
				if tc.returned == 1 && (len(result.Rows[0]) != 1 || string(result.Rows[0][0]) != managedRemoveMembership) {
					t.Fatal("policy returned something other than retained managed removal policy")
				}
				if measureTarget {
					if sample == 0 {
						wire, err := pgx.CollectExactlyOneRow(targetRows("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+ssoProviderManagedMembershipTargetSQL), pgx.RowTo[[]byte])
						if err != nil {
							t.Fatal("explain actual Raw pgx target SQL", err)
						}
						plan := parseBulkQueryPlan(t, wire)
						examined := assertManagedMembershipRemovalPolicyPlan(t, plan.Plan)
						if tc.returned == 1 {
							for _, relation := range []string{"connections", "managed_connections", "users", "provider_role_sources"} {
								if examined[relation] != 1 {
									t.Fatal("target lost an exact indexed join", relation, examined)
								}
							}
						}
						t.Logf("target actual SQL=%s; args from SSOProviderDeletionManagedMembershipTargetScope.args: six strings and []byte; Raw pgx OIDs=%v formats=%v; returned=%d examined=%v server=%.3fms plan=%s", ssoProviderManagedMembershipTargetSQL, targetDescription.ParamOIDs, targetBindings.ParamFormats, tc.returned, examined, plan.ExecutionMS, wire)
					}
					started := time.Now()
					got, err := pgx.CollectRows(targetRows(ssoProviderManagedMembershipTargetSQL), func(row pgx.CollectableRow) ([]any, error) { return row.Values() })
					targetSamples[sample] = time.Since(started)
					if err != nil || len(got) != tc.returned {
						t.Fatal("detached target returned wrong exact cardinality", len(got), tc.returned, err)
					}
					if tc.returned == 1 && !reflect.DeepEqual(got[0], []any{"7", int64(3), managedRemoveMembership}) {
						t.Fatal("target lost retained native connection/User generations or policy", got[0])
					}
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(samples[:])
			t.Logf("three warm native policy round trips p50=%s max=%s; returned=%d; encoding/acquisition/begin/rollback/EXPLAIN excluded; Apply and final each issue this one statement", samples[1], samples[2], tc.returned)
			if measureTarget {
				slices.Sort(targetSamples[:])
				t.Logf("three warm Raw pgx preparation round trips p50=%s max=%s; returned=%d; result transfer/decoding included; encoding/acquisition/begin/rollback/EXPLAIN excluded; preparation adds one unlocked exact statement", targetSamples[1], targetSamples[2], tc.returned)
			}
		})
	}
}

func assertManagedMembershipRemovalPolicyPlan(t *testing.T, root bulkQueryPlanNode) map[string]float64 {
	t.Helper()
	examined := make(map[string]float64)
	var indexed bool
	var visit func(bulkQueryPlanNode)
	visit = func(node bulkQueryPlanNode) {
		if strings.Contains(node.NodeType, "Scan") && slices.Contains([]string{"connections", "managed_connections", "users", "provider_role_sources"}, node.Relation) {
			if node.Index == "" && node.NodeType != "Bitmap Heap Scan" {
				t.Fatal("retained policy lost indexed access", node)
			}
			indexed = indexed || node.Index != ""
			if node.NodeType != "Bitmap Index Scan" {
				examined[node.Relation] += (node.Rows + node.Filtered) * node.Loops
				if examined[node.Relation] > 1 {
					t.Fatal("policy examined unrelated retained rows", node.Relation, examined[node.Relation])
				}
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	// A missing scoped key may make later join probes unnecessary. Do not
	// demand an unexecuted specific index when another indexed zero-row probe
	// already establishes absence under the normal planner.
	if !indexed || root.SharedHits+root.SharedRead > 64 {
		t.Fatal("policy lost bounded indexed physical work", root)
	}
	return examined
}
