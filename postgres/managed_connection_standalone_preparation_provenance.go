package scimpostgres

// WithStandalonePatchPreparationProvenance selects original-profile retention
// for newly prepared native managed standalone User PATCH requests. Install
// identity/postgres's SCIMStandalonePreparationProvenanceMigrationSource after
// its standalone preparation disposition history on the same primary first.
// Use the selected copy for both provisioning and preparation disposition.
//
// The original service is unchanged. This does not change request namespaces,
// configuration digests, encryption profiles, current authorization or routes.
// Legacy preparations keep unknown provenance and require authentication under
// the exact current profile; a rotated legacy preparation remains unresolved.
func (s *ManagedConnectionService) WithStandalonePatchPreparationProvenance() (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil {
		return nil, ErrInvalidConfiguration
	}
	selected := *s
	writer := *s.writer()
	writer.standalonePatchPreparationProvenance = true
	selected.writer = func() *managedConnectionWriter { return &writer }
	return &selected, nil
}
