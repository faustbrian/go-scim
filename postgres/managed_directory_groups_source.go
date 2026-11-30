package scimpostgres

import (
	"context"

	scim "github.com/faustbrian/go-scim"
)

// DirectoryGroupsSource selects a directory-only GroupsService for one exact
// live managed connection. Trusted composition supplies the installed scope,
// not a provisioning bearer. Use this handle for direct Group-to-User sync;
// mixed User/role successor processing is not supported. It does not enable
// Group or Bulk protocol execution. Install the existing managed and Group
// schemas before using the source.
//
// Selection is not a live authority observation. The caller must still observe
// the source and use its native Apply/final fences in separately authorized SSO
// work. Reselect after a connection configuration or credential version change;
// the old handle cannot observe a successor or a deletion-pending connection.
func (s *ManagedConnectionService) DirectoryGroupsSource(ctx context.Context, scope scim.Scope) (*GroupsService, error) {
	if ctx == nil {
		return nil, ErrInvalidConfiguration
	}
	selector, err := s.SelectDirectoryStartSource(scope)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	native, err := selector.load(ctx)
	if err != nil {
		return nil, err
	}
	// Deliberately omit the protocol adapter. Execute and both Bulk constructors
	// require it, so this composition cannot become a protocol graph.
	return &GroupsService{native: native}, nil
}
