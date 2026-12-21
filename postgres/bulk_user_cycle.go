package scimpostgres

// WithUserCreateCycles returns a copy selecting atomic create-only Bulk
// components containing Users. Configured reference-valued User extension
// attributes can refer to newly allocated Groups, including Groups containing
// those Users. All members retain their original commands and commit together.
// Install this reader on every executor sharing the connection before selecting
// this profile; older executors reject User-containing cycles. Managed connection
// adapters and conditional User mutations are not selected by this method.
func (s *BulkService) WithUserCreateCycles() *BulkService {
	if s == nil || s.graph == nil {
		return nil
	}
	graph := *s.graph
	graph.allowUserCreateCycles = true
	return &BulkService{graph: &graph}
}
