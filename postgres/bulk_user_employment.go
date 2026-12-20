package scimpostgres

import scim "github.com/faustbrian/go-scim"

// WithUserEmployment returns a copy selecting the fixed address-and-employment
// User core for fresh Bulk admissions. It adds only title and userType to the
// address-aware profile, not authoritative identity or organization mappings.
// Historical Schema1/2/3/4 preparations retain their original core and results.
// Upgrade all readers before selecting this profile: unselected or older
// readers reject its new sealed Schema5 preparation rather than reinterpreting
// it. The original authority, conditional writes and native transactions remain
// unchanged. This selects no managed protocol or HTTP route.
func (s *BulkService) WithUserEmployment() *BulkService {
	if s == nil || s.graph == nil {
		return nil
	}
	graph := *s.graph
	graph.userCoreProfile = scim.BulkUserEmploymentV1
	return &BulkService{graph: &graph}
}
