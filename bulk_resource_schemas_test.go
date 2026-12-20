package scim

import (
	"bytes"
	"reflect"
	"testing"
)

func bulkResourceExtension(id, name, attribute string) Schema {
	return Schema{ID: id, Name: name, Attributes: []Attribute{{Name: attribute, Type: "reference", Mutability: "readWrite", Returned: "default", Uniqueness: "none"}}}
}

func TestBulkResourceSchemasKeepSelectedPathsAndResolutionResourceScoped(t *testing.T) {
	users := []Schema{bulkResourceExtension("urn:example:bulk:user", "UserReferences", "manager")}
	groups := []Schema{bulkResourceExtension("urn:example:bulk:group", "GroupReferences", "owner")}
	body := []byte(`{"schemas":["` + bulkRequestSchema + `"],"Operations":[` +
		`{"method":"PATCH","path":"/Users/follower","data":{"schemas":["` + patchSchema + `"],"Operations":[{"op":"replace","path":"urn:example:bulk:user:manager","value":"bulkId:person"}]}},` +
		`{"method":"PATCH","path":"/Groups/team","data":{"schemas":["` + patchSchema + `"],"Operations":[{"op":"replace","path":"urn:example:bulk:group:owner","value":"bulkId:person"}]}},` +
		`{"method":"POST","bulkId":"person","path":"/Users","data":{"userName":"person"}},` +
		`{"method":"PATCH","path":"/Groups/team","data":{"schemas":["` + patchSchema + `"],"Operations":[{"op":"replace","path":"urn:example:bulk:user:manager","value":"bulkId:person"}]}},` +
		`{"method":"PATCH","path":"/Users/follower","data":{"schemas":["` + patchSchema + `"],"Operations":[{"op":"replace","path":"urn:example:bulk:group:owner","value":"bulkId:person"}]}}]}`)
	plan, err := ParseBulkWithSchemas(body, BulkSchemaConfig{UserExtensions: users, GroupExtensions: groups}, DefaultBulkPolicy(), DefaultLimits())
	if err != nil {
		t.Fatal("parse independently selected resource descriptors", err)
	}
	operations := plan.Operations()
	for _, index := range []int{0, 1} {
		if operations[index].Error != nil || !reflect.DeepEqual(operations[index].Dependencies, []int{2}) {
			t.Fatal("selected resource lost its declared reference dependency", index)
		}
	}
	for _, index := range []int{3, 4} {
		if operations[index].Error == nil || operations[index].Error.StatusCode() != 400 || operations[index].Error.SCIMType() != "invalidPath" || len(operations[index].Dependencies) != 0 {
			t.Fatal("a descriptor crossed the selected resource boundary", index)
		}
	}
	users[0].ID, users[0].Attributes[0].Type = "urn:example:changed", "string"
	groups[0].Attributes[0].Type = "string"
	for _, index := range []int{0, 1} {
		resolved, err := plan.ResolveOperation(index, map[int]string{2: "native-person"})
		if err != nil || !bytes.Contains(resolved.Data, []byte(`"value":"Users/native-person"`)) || bytes.Contains(resolved.Data, []byte("bulkId:")) {
			t.Fatal("resolution lost the immutable resource-specific descriptor", index, err)
		}
	}
}

func TestBulkResourceSchemasPreserveLegacySharedAndCoreOnlyParsing(t *testing.T) {
	extension := bulkResourceExtension("urn:example:bulk:shared", "SharedReferences", "manager")
	body := []byte(`{"schemas":["` + bulkRequestSchema + `"],"Operations":[` +
		`{"method":"PATCH","path":"/Users/person","data":{"schemas":["` + patchSchema + `"],"Operations":[{"op":"replace","path":"urn:example:bulk:shared:manager","value":"Users/other"}]}},` +
		`{"method":"PATCH","path":"/Groups/team","data":{"schemas":["` + patchSchema + `"],"Operations":[{"op":"replace","path":"urn:example:bulk:shared:manager","value":"Users/other"}]}}]}`)
	legacy, err := ParseBulk(body, []Schema{extension}, DefaultBulkPolicy(), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	shared, err := ParseBulkWithSchemas(body, BulkSchemaConfig{UserExtensions: []Schema{extension}, GroupExtensions: []Schema{extension}}, DefaultBulkPolicy(), DefaultLimits())
	if err != nil || !reflect.DeepEqual(legacy.Operations(), shared.Operations()) || !bytes.Equal(legacy.CanonicalRequest(), shared.CanonicalRequest()) {
		t.Fatal("legacy shared extension selection or canonical intent changed", err)
	}
	coreOnly, err := ParseBulkWithSchemas(body, BulkSchemaConfig{}, DefaultBulkPolicy(), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range coreOnly.Operations() {
		if operation.Error == nil || operation.Error.SCIMType() != "invalidPath" {
			t.Fatal("unconfigured extension path was admitted")
		}
	}
}

func TestBulkResourceSchemasRejectInvalidAndConflictingDescriptors(t *testing.T) {
	extension := bulkResourceExtension("urn:example:bulk:shared", "SharedReferences", "manager")
	conflict := extension
	conflict.Name = "DifferentDescriptor"
	body := []byte(`{"schemas":["` + bulkRequestSchema + `"],"Operations":[{"method":"DELETE","path":"/Users/person"}]}`)
	for _, schemas := range []BulkSchemaConfig{
		{UserExtensions: []Schema{{ID: userSchema}}},
		{GroupExtensions: []Schema{{ID: groupSchema}}},
		{UserExtensions: []Schema{extension}, GroupExtensions: []Schema{conflict}},
	} {
		plan, err := ParseBulkWithSchemas(body, schemas, DefaultBulkPolicy(), DefaultLimits())
		if err == nil || len(plan.Operations()) != 0 {
			t.Fatal("invalid resource descriptors produced an executable plan")
		}
	}
}
