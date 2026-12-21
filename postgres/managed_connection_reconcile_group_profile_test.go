package scimpostgres

import (
	"testing"

	scimorganization "github.com/faustbrian/go-scim/organization"
)

func TestManagedReconcileGroupProfileFreezesOneExactMappingAndOriginalIdentity(t *testing.T) {
	c := scimorganization.DirectoryMappingConfig{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", MappingVersion: 7,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: "AAAAAAAAAAAAAAAAAAAAAQ", TeamID: "team"}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: "AAAAAAAAAAAAAAAAAAAAAg", UserID: "member"}}}
	p, err := newManagedReconcileGroupPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	identity := p.configuration("original-native-profile")
	if identity == "original-native-profile" || identity == "" {
		t.Fatal("selected mapping reused default original identity")
	}
	c.Groups[0].TeamID = "changed"
	changed, err := newManagedReconcileGroupPolicy(c)
	if err != nil || changed.configuration("original-native-profile") == identity || p.configuration("original-native-profile") != identity {
		t.Fatal("mapping mutation changed retained policy or reused original identity", err)
	}
	if p.configuration("other-native-profile") == identity {
		t.Fatal("group selection discarded native profile identity")
	}
	c.Groups = append(c.Groups, scimorganization.DirectoryGroupTeamMapping{GroupID: "AAAAAAAAAAAAAAAAAAAAAw", TeamID: "extra"})
	if selected, err := newManagedReconcileGroupPolicy(c); err == nil || selected != nil {
		t.Fatal("one-edge profile silently admitted a wider plan")
	}
}
