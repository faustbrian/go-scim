package scimpostgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// DirectorySourcePassAdvanceCustody privately retains the exact original native
// observation and epoch authenticated from an initial User selector, an ordinary
// User/Group cursor or a separate exhausted User terminal. It grants no
// synchronization, page-advance or finish permission. Zero values deny.
// It owns no resources, is safe to copy
// concurrently and cannot be serialized. Use the same configured native Service
// for both Work fences; after restart, prepare from the original sealed bytes.
type DirectorySourcePassAdvanceCustody struct {
	observation DirectorySourceObservation
	epoch       DirectorySourceEpoch
}

// PrepareDirectorySourcePassAdvanceCustody authenticates bounded existing sealed
// custody with its exact selected native purpose, profile and original deadline.
// Run this before reserving or opening Work: the existing envelope provider may
// perform IO, bounded by MaximumDuration and the caller's context. Missing,
// foreign, malformed, wrong-purpose or expired custody returns zero and an error.
// This restores the original authority observations; it captures no fresh
// authority, opens no transaction and changes no keyset, epoch or storage.
// Current source validity still requires both dedicated Advance Work fences.
func (s *GroupsService) PrepareDirectorySourcePassAdvanceCustody(ctx context.Context, kind DirectorySourcePassCursorKind, retained []byte) (DirectorySourcePassAdvanceCustody, error) {
	if kind == DirectorySourcePassUserStart {
		// Initial selection belongs only to Advance preparation. Keep the
		// committed-child recovery opener and resealer purpose-limited.
		start, err := s.openDirectoryUserInventoryStart(ctx, retained)
		if err != nil {
			return DirectorySourcePassAdvanceCustody{}, err
		}
		original, err := start.restore(s.native)
		if err != nil {
			return DirectorySourcePassAdvanceCustody{}, err
		}
		if _, err := original.bindings(ctx); err != nil {
			return DirectorySourcePassAdvanceCustody{}, err
		}
		return DirectorySourcePassAdvanceCustody{observation: original, epoch: start.source.epoch}, nil
	}
	cursor, err := s.openDirectorySourcePassCursor(ctx, kind, retained)
	if err != nil {
		return DirectorySourcePassAdvanceCustody{}, err
	}
	// The native purpose-specific opener has already checked ordinary keysets
	// or the distinct empty terminal. Restore only its authenticated admission;
	// ordinary cursor.restore would incorrectly reject the terminal's keyset.
	admission, err := s.native.restoreAdmission(cursor.admission, time.Now().UTC())
	if err != nil {
		return DirectorySourcePassAdvanceCustody{}, err
	}
	original := DirectorySourceObservation{source: s.native, admission: admission}
	if _, err := original.bindings(ctx); err != nil {
		return DirectorySourcePassAdvanceCustody{}, err
	}
	return DirectorySourcePassAdvanceCustody{observation: original, epoch: cursor.epoch}, nil
}

// Fields returns fresh caller-owned copies of the original scim.directory-source
// and scim.directory-source-pass-epoch commitments. Include both unchanged fields
// in the original Advance command before reservation. It performs no IO or
// freshness renewal. Zero or expired custody returns nil and an error. Detached
// fields confer no permission and must not be logged or exposed in responses.
func (c DirectorySourcePassAdvanceCustody) Fields() ([]identity.FeatureField, error) {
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

// RequireDirectorySourcePassAdvanceCustody borrows only the exact registered
// source-pass Advance owner's original Apply Work and command. It delegates to
// the dedicated Advance epoch fence with the prepared original observation and
// epoch, preserving the existing authority and connection-lock order. It never
// decrypts, calls a key provider, reobserves authority or creates a transaction.
// Propagate errors and also call AtCommit. The SSO owner independently authorizes
// synchronization and proves its selected generation and lane state.
func (s *GroupsService) RequireDirectorySourcePassAdvanceCustody(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, custody DirectorySourcePassAdvanceCustody) error {
	return s.RequireDirectorySourcePassAdvanceEpoch(ctx, w, owner, command, custody.observation, custody.epoch)
}

// RequireDirectorySourcePassAdvanceCustodyAtCommit rechecks the same prepared
// original through the dedicated Advance epoch fence during the exact owner's
// CheckFeatureCommit invocation after provisional effects. It cannot replace
// the Apply fence or renew custody, and performs no envelope-provider IO.
func (s *GroupsService) RequireDirectorySourcePassAdvanceCustodyAtCommit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, custody DirectorySourcePassAdvanceCustody) error {
	return s.RequireDirectorySourcePassAdvanceEpochAtCommit(ctx, w, owner, command, custody.observation, custody.epoch)
}

// Format prevents diagnostics from disclosing retained original source custody.
func (DirectorySourcePassAdvanceCustody) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectorySourcePassAdvanceCustody(redacted)"))
}

// MarshalJSON forbids implicit export of the original observation and epoch.
func (DirectorySourcePassAdvanceCustody) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText forbids exporting in-memory advance custody as text.
func (DirectorySourcePassAdvanceCustody) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
