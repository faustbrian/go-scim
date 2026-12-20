package scim

// RFC 7643 section 4.1.2 requires alpha-2 format for an assigned core address
// country. Validate the resource path, not an attribute name alone: extension
// fields called country have their own schema and must not inherit this rule.
// Empty strings are unassigned under RFC 7643 section 2.5. Case is preserved;
// the declared case-insensitive comparison remains shared with other strings.
func (s *protocolService) validAddressCountries(attributes map[string]any) bool {
	if s.profile.schema.ID != userSchema || attributes["addresses"] == nil {
		return true
	}
	addresses, ok := attributes["addresses"].([]any)
	if !ok {
		return false
	}
	for _, element := range addresses {
		address, ok := element.(map[string]any)
		if !ok {
			return false
		}
		if address["country"] == nil || address["country"] == "" {
			continue
		}
		country, ok := address["country"].(string)
		if !ok || len(country) != 2 {
			return false
		}
		for i := range len(country) {
			letter := country[i]
			if !(letter >= 'A' && letter <= 'Z' || letter >= 'a' && letter <= 'z') {
				return false
			}
		}
	}
	return true
}
