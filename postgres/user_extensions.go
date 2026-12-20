package scimpostgres

import (
	"slices"

	scim "github.com/faustbrian/go-scim"
)

// Native configuration outlives each root protocol instance, especially in the
// managed provisioning template. Snapshot all descriptor slices before retaining
// that template or computing the connection identity, not only inside the root.
func cloneUserExtensions(schemas []scim.Schema) []scim.Schema {
	result := slices.Clone(schemas)
	for i := range result {
		result[i].Attributes = cloneUserExtensionAttributes(result[i].Attributes)
	}
	return result
}

func cloneUserExtensionAttributes(attributes []scim.Attribute) []scim.Attribute {
	result := slices.Clone(attributes)
	for i := range result {
		result[i].SubAttributes = cloneUserExtensionAttributes(result[i].SubAttributes)
		result[i].ReferenceTypes = slices.Clone(result[i].ReferenceTypes)
		result[i].CanonicalValues = slices.Clone(result[i].CanonicalValues)
	}
	return result
}
