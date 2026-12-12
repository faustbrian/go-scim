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

// WithUnstartedStandalonePatchPreparationRetirement selects retirement of a
// genuinely unstarted standalone managed User PATCH on a copy. Select
// WithStandalonePatchPreparationProvenance first and install the kernel's
// SCIMStandaloneUnstartedPreparationMigrationSource after the existing
// disposition and provenance histories before using the selected service.
//
// The existing disposition still requires the exact retired connection, native
// checkpoints, current clear hold and independent retention authorization.
// Successful erasure permanently retires the original command identity without
// inventing its journal or result. Unknown legacy provenance and claimed origins
// without a committed result remain unresolved; committed legacy inputs keep
// their existing current-profile fallback. Other routes are unchanged.
func (s *ManagedConnectionService) WithUnstartedStandalonePatchPreparationRetirement() (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil {
		return nil, ErrInvalidConfiguration
	}
	writer := *s.writer()
	if !writer.standalonePatchPreparationProvenance {
		return nil, ErrInvalidConfiguration
	}
	selected := *s
	writer.unstartedStandalonePatchRetirement = true
	selected.writer = func() *managedConnectionWriter { return &writer }
	return &selected, nil
}

// WithTerminalPreconditionStandalonePatchPreparationDisposition extends the
// existing protected retirement on a copy to an exact, durably aborted native
// precondition result with known original provenance. Select unstarted
// retirement and install identity/postgres's
// SCIMStandaloneTerminalPreconditionPreparationMigrationSource after the
// required unstarted history on the same primary before using the copy.
//
// Authority, admitted connection state, current hold, and original sealed
// input authentication are unchanged. Only the retained input is erased;
// the original command and typed noncommit result stay intact. Other aborts,
// unresolved claims and unknown aborted provenance remain outside this path.
func (s *ManagedConnectionService) WithTerminalPreconditionStandalonePatchPreparationDisposition() (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil {
		return nil, ErrInvalidConfiguration
	}
	writer := *s.writer()
	if !writer.standalonePatchPreparationProvenance || !writer.unstartedStandalonePatchRetirement {
		return nil, ErrInvalidConfiguration
	}
	selected := *s
	writer.terminalPreconditionPatchDisposition = true
	selected.writer = func() *managedConnectionWriter { return &writer }
	return &selected, nil
}
