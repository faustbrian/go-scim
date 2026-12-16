package scimpostgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// DirectorySourcePassFinishCustody privately retains the exact original native
// observation and epoch authenticated from a sealed terminal User page. Zero
// values deny. It owns no resources, is safe to copy concurrently and cannot be
// serialized. Use the same configured native Service instance for its Work
// fences; a restarted process prepares new in-memory custody from the original
// sealed terminal. It grants no synchronization or generation-completion right.
type DirectorySourcePassFinishCustody struct {
	observation DirectorySourceObservation
	epoch       DirectorySourceEpoch
}

// PrepareDirectorySourcePassFinishCustody authenticates bounded existing sealed
// terminal custody under the current closed native profile and its original
// deadline. It must run before reserving or opening Work: the existing envelope
// provider may perform IO. MaximumDuration and the caller's context bound that
// operation. Missing, foreign, malformed or expired custody returns zero and an
// error. It captures no new authority or epoch, opens no transaction and changes
// no storage. Current source validity still requires both native Work fences.
func (s *GroupsService) PrepareDirectorySourcePassFinishCustody(ctx context.Context, retained []byte) (DirectorySourcePassFinishCustody, error) {
	terminal, err := s.openDirectoryUserInventoryTerminal(ctx, retained)
	if err != nil {
		return DirectorySourcePassFinishCustody{}, err
	}
	original, err := terminal.restore(s.native)
	if err != nil {
		return DirectorySourcePassFinishCustody{}, err
	}
	if _, err := original.bindings(ctx); err != nil {
		return DirectorySourcePassFinishCustody{}, err
	}
	return DirectorySourcePassFinishCustody{observation: original, epoch: terminal.source.epoch}, nil
}

// Fields returns fresh caller-owned copies of the original scim.directory-source
// and scim.directory-source-pass-epoch commitments for the exact finish command
// before reservation. It performs no IO, reobservation or freshness renewal.
// Include both unchanged fields in the original command. Zero or expired custody
// returns nil and an error. These detached fields confer no permission and must
// not be logged or exposed in protocol responses.
func (c DirectorySourcePassFinishCustody) Fields() ([]identity.FeatureField, error) {
	bindings, err := c.observation.Bindings()
	if err != nil {
		return nil, err
	}
	if c.epoch.Scope != bindings.Scope || c.epoch.ConnectionVersion != bindings.ConnectionVersion {
		return nil, identity.ForbiddenError{}
	}
	source, err := c.observation.Field()
	if err != nil {
		return nil, err
	}
	epoch, err := DirectorySourcePassEpochField(c.epoch)
	if err != nil {
		return nil, err
	}
	return []identity.FeatureField{source, epoch}, nil
}

// RequireDirectorySourcePassFinishCustody borrows the exact registered SSO
// source-pass finish owner's original Apply Work and command. It delegates to
// RequireDirectorySourcePassEpoch with the prepared original observation and
// epoch, preserving the existing authority and connection-lock order. It never
// decrypts, calls a key provider, reobserves authority or creates a transaction.
// Propagate errors and also call the AtCommit fence. The SSO owner independently
// authorizes synchronization and proves its selected generation and lane state.
func (s *GroupsService) RequireDirectorySourcePassFinishCustody(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, custody DirectorySourcePassFinishCustody) error {
	return s.RequireDirectorySourcePassEpoch(ctx, w, owner, command, custody.observation, custody.epoch)
}

// RequireDirectorySourcePassFinishCustodyAtCommit rechecks the same prepared
// original through RequireDirectorySourcePassEpochAtCommit during the exact
// owner's terminal CheckFeatureCommit invocation, after provisional effects.
// It must not replace the Apply fence or renew custody. Both methods perform
// only the existing borrowed-Work source and epoch checks, without provider IO.
func (s *GroupsService) RequireDirectorySourcePassFinishCustodyAtCommit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, custody DirectorySourcePassFinishCustody) error {
	return s.RequireDirectorySourcePassEpochAtCommit(ctx, w, owner, command, custody.observation, custody.epoch)
}

// Format prevents diagnostics from disclosing retained original source custody.
func (DirectorySourcePassFinishCustody) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectorySourcePassFinishCustody(redacted)"))
}

// MarshalJSON forbids implicit export of the original observation and epoch.
func (DirectorySourcePassFinishCustody) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText forbids exporting in-memory finish custody as text.
func (DirectorySourcePassFinishCustody) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
