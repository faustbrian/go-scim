//go:build integration

package scimpostgres

import (
	"crypto/sha256"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestManagedDirectoryStartSourceRepresentativePlans(t *testing.T) {
	const tenant, foreign = "AAAAAAAAAAAAAAAAAAAACA", "AAAAAAAAAAAAAAAAAAAADA"
	const dense, sparse = "AAAAAAAAAAAAAAAAAAAACQ", "AAAAAAAAAAAAAAAAAAAACg"
	f := newNativeFixture(t, identity.TenantID(tenant), identity.TenantID(foreign))
	installManagedConnectionFixtureMigration(t, f)
	installManagedDeletionAdmissionFixture(t, f)
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated directory source measurements", err)
	}
	// Match the deletion-plan distribution without needing its unrelated
	// admission rows: this source SELECT reads only the two connection tables.
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE directory_start_source_plan_fixture AS
 SELECT n,CASE WHEN n<=8003 THEN $1 ELSE $2 END::text tenant_id,
 CASE WHEN n<=8000 THEN $3 WHEN n<=8003 THEN $4 ELSE translate(rtrim(encode(decode(md5('directory-source-org-'||(n%40)),'hex'),'base64'),'='),'+/','-_') END::text organization_id,
 translate(rtrim(encode(decode(md5('directory-source-connection-'||n),'hex'),'base64'),'='),'+/','-_') connection_id,
 translate(rtrim(encode(decode(md5('directory-source-command-'||n),'hex'),'base64'),'='),'+/','-_') command_id,
 CASE WHEN n=2 THEN 'deletion-pending' WHEN n=3 THEN 'deleted' ELSE 'active' END::text state
 FROM generate_series(1,10003) n`, tenant, foreign, dense, sparse); err != nil {
		t.Fatal("seed representative directory source keys", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.organizations
 (tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 SELECT DISTINCT tenant_id,organization_id,'directory-source-'||md5(organization_id),'Directory source plan','active',1,1,1,1
 FROM directory_start_source_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Truncate(time.Microsecond).Add(time.Hour)
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,'directory-source-provider',connection_id,'directory-source-credential',sha256('directory source credential'),sha256('directory source configuration'),1,state,$1,1,1,command_id,sha256('directory source effect')
 FROM directory_start_source_plan_fixture`, expiry); err != nil {
		t.Fatal("seed representative source bindings", err)
	}
	mappings := []byte(`[{"source":"userName","target":"scim_user_name","writable":true}]`)
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT tenant_id,organization_id,'directory-source-provider',connection_id,$1,'remove-membership'
 FROM directory_start_source_plan_fixture`, mappings); err != nil {
		t.Fatal("seed representative source mappings", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.managed_connections`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var bindings, managed int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.connections'::regclass,'scim.managed_connections'::regclass) AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(indexdef ORDER BY indexname)::text FROM pg_indexes
 WHERE schemaname='scim' AND tablename IN('connections','managed_connections')),
 (SELECT count(*) FROM scim.connections),(SELECT count(*) FROM scim.managed_connections)`).Scan(&engine, &columns, &indexes, &bindings, &managed); err != nil {
		t.Fatal("capture actual directory source plan context", err)
	}
	if managed != 10003 || bindings < managed {
		t.Fatal("representative directory source population changed", bindings, managed)
	}
	t.Logf("%s; connections=%d managed=%d; dense organization=8000, sparse=3, unrelated tenant=2000 across 40 organizations; two inactive bindings retain mappings; freshly analyzed; normal planner, warm serial isolated fixture, no concurrent writer or production-load claim; columns=%s; indexes=%s", engine, bindings, managed, columns, indexes)
	prepareManagedPointQuery(t, f, connection, "directory-start-source", managedDirectoryStartSourceSQL, []uint32{25, 25, 25, 25})
	credential := sha256.Sum256([]byte("directory source credential"))
	configuration := sha256.Sum256([]byte("directory source configuration"))
	for _, selected := range []struct {
		name, org string
		n         int
		want      int
	}{
		{"dense-active", dense, 1, 1},
		{"sparse-active", sparse, 8001, 1},
		{"deletion-pending", dense, 2, 0},
		{"deleted", dense, 3, 0},
	} {
		var id string
		if err := connection.QueryRow(f.ctx, `SELECT connection_id FROM directory_start_source_plan_fixture WHERE n=$1`, selected.n).Scan(&id); err != nil {
			t.Fatal(err)
		}
		modes := []string{"exact"}
		if selected.want == 1 {
			modes = append(modes, "absent", "foreign-tenant", "foreign-organization", "foreign-provider")
		}
		for _, mode := range modes {
			t.Run(selected.name+"/"+mode, func(t *testing.T) {
				args := []any{tenant, selected.org, "directory-source-provider", id}
				want := selected.want
				switch mode {
				case "absent":
					args[3], want = "AAAAAAAAAAAAAAAAAAAABQ", 0
				case "foreign-tenant":
					args[0], want = foreign, 0
				case "foreign-organization":
					args[1], want = "AAAAAAAAAAAAAAAAAAAACw", 0
				case "foreign-provider":
					args[2], want = "absent-provider", 0
				}
				t.Logf("directory start source actual synthetic bindings=%v", args)
				measureManagedPointQuery(t, f, connection, "directory-start-source", managedDirectoryStartSourceSQL, args, want, 1, []string{"connections", "managed_connections"}, func(row []any) bool {
					if len(row) != 8 || !reflect.DeepEqual(row[:6], []any{mappings, "remove-membership", "1", "directory-source-credential", credential[:], configuration[:]}) {
						return false
					}
					actualExpiry, expiryOK := row[6].(time.Time)
					now, nowOK := row[7].(time.Time)
					return expiryOK && actualExpiry.Equal(expiry) && nowOK && !now.IsZero() && now.Before(actualExpiry)
				})
			})
		}
	}
	t.Log("incremental directory-start source cost only: one point SELECT; three warm complete pgx client samples per case exclude pool acquisition, fixture setup, remote source work, authority admission and final fence; no predecessor query or end-to-end start latency claim")
}
