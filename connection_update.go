package scim

// ConnectionUpdateResult contains only the original committed administrative
// successor. It never contains bearer material, credential digests, or fresh
// permission; a replay may describe a version older than the current record.
type ConnectionUpdateResult struct {
	Connection ConnectionRecord
}
