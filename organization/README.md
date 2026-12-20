# SCIM organization mapping

This optional Go 1.27 module maps direct SCIM Group/User source IDs to
explicitly configured existing teams and users. Construct a
`DirectoryMapper` with one tenant, organization, provider, connection and
mapping version, plus case-exact Group and User mappings. It copies the
configuration, rejects duplicate source IDs or an unmapped edge, and never
infers roles, traverses nested groups or creates organization accounts.

`MapDirectoryDelta` returns a detached ordered batch. It retains the
original SSO scope, predecessor, source IDs and child command IDs.
Mapping is a policy decision, not proof of an installed source, current
membership or a durable write.

`SelectDirectoryGroupTarget` is the read-only selection seam for discovered
direct Group/User edges. Supply `DirectoryGroupMappingObservation` with the exact
tenant, organization, provider, connection and mapping version, discovered
`GroupID` and `MemberID`, and the actual observed local `UserID` link. It returns
a `DirectoryGroupMappingTarget` containing the configured team and that same
local User only when every scope field and both case-exact source mappings
agree. It never substitutes the configured User for a different actual link.
Configuration remains the immutable snapshot created by `NewDirectoryMapper`.

Zero mappers or malformed observations return `ErrInvalidMappingInput`;
well-formed different scopes or versions, unmapped sources and different local
User links return `ErrMappingDenied`. Every error returns a zero target. The
same 128-byte identifier grammar and 1..1,000-entry configuration bounds apply.
Observation and target values redact formatting and structured logging and
reject implicit JSON and text serialization with `ErrSensitiveSerialization`.

This lookup creates no action, synthetic SSO child, command or receipt, and does
not establish live membership, target existence or source authority. Obtain
fresh authoritative source and local-link evidence separately. Nested Groups,
role mapping and source-attributed organization contribution inventory remain
separate; selection does not authorize drift repair or change `MapDirectoryDelta`.

To compose with SSO, construct `DirectoryReconciler` with the mapper and
the deployment's authorized native `DirectoryMembershipExecutor`. The
reconciler maps the complete batch before calling the executor and validates
the exact ordered receipts against its retained source batch. The native
executor must preserve original command custody and obtain receipts from
the authoritative transaction owner. SSO alone persists the checkpoint.
If execution stops before every child outcome is observed, the reconciler
returns the exact observed prefix and the execution or cancellation error.
The partial result cannot advance the checkpoint and says nothing about
whether unobserved children committed.
The mapping module has no database, HTTP routes, scheduler or retry store.

## Ordered mixed reconciliation mapping

Construct `NewDirectoryMixedMapper` with a configured `DirectoryUserMapper`
and at least one Group policy: a membership `DirectoryMapper`, an explicit
`DirectoryRoleMapper`, or both. All selected policies must agree on the source
partition and mapping version. When both Group policies are supplied, their
source Group IDs must not overlap. Any source User ID shared by two policies
must select the same local user in both.

`MapDirectoryMixedDelta` returns the detached original SSO batch and one
typed intent per child in the original order. An intent selects exactly one of
`User`, `Membership` or `Role`. If any child is unselected or invalid, the
whole mapping fails with no partial result. Nothing in the output changes
admission, grants permissions or settles the SSO checkpoint. Keep the existing
single-profile mappers when mixed mapping is not needed.

## Opt-in Group role mapping

`NewDirectoryRoleMapper` snapshots the exact Group and member mapping plus
one explicit role selection for each configured Group/team. A role must be
a custom role ID, never a static organization role. A Group's display name
or source ID cannot infer a role. The ordinary `DirectoryMapper` stays
membership-only.

`MapDirectoryRoleDelta` returns the original SSO batch and ordered mapped
edges with their explicit role IDs, or no result on failure.
`MatchesDirectoryRoleSource` compares a detached source and target to this
configuration without reading storage. It does not certify the Group edge,
enrolled native team-role binding, provider or organization authority.

`DirectoryRoleMapper.SelectDirectoryRoleTarget` also accepts an exact
`DirectoryGroupMappingObservation` from an authorized native inventory. It
selects only the configured team, custom role and actual local User link,
without creating an effect delta or choosing an action. Foreign partitions,
stale versions, unmapped resources and a changed local link return
`ErrMappingDenied` with no target. This read-only selection proves no source
activity, target eligibility or permission; mutation still requires the native
SSO and organization owners. Its target redacts implicit diagnostics and denies
implicit serialization.

## Opt-in User mapping

`DirectoryUserMapper` separately selects User admission and source-owned
organization withdrawal policy. Construct it with
`NewDirectoryUserMapper(DirectoryUserMappingConfig{...})`, the exact tenant,
organization, provider, connection and positive current mapping version,
1..1,000 explicit `Members`, and `AllowAdmission`, `AllowWithdrawal`, or both.
The zero mapper and an all-disabled configuration reject every action.
Configuration is snapshotted; update the version by constructing a new mapper.

`MapDirectoryUserDelta` preserves the original SSO envelope and ordered child
commands, source User resource IDs and revisions. It selects
`DirectoryUserAdmit`, `DirectoryUserWithdrawInactive` or
`DirectoryUserWithdrawDeleted` for the explicitly mapped existing local user.
Only the exact source User resource ID is a mapping key. There is no fallback
to aliases, externalId, usernames, emails, display names or Group mappings.
Duplicate source mapping rows are rejected, including identical duplicates.

The mapper accepts bounded all-User batches, including combined admission
and withdrawal actions, but rejects Group-only or mixed Group/User batches.
Wrong scope or version, unknown resources or unselected actions return
`ErrMappingDenied`; malformed or unsupported input returns
`ErrInvalidMappingInput`. Every failure returns zero output. Implicit
formatting and structured logs redact identifiers; implicit JSON and text
serialization return `ErrSensitiveSerialization`.

This output is mapping policy, not source authority, authorization, a durable
receipt or a checkpoint. A native executor must obtain the original source
observation, current policy and authoritative identity and organization
decisions before applying effects under the original child command. The
executor may support a narrower batch size than the pure mapper. The User
mapper does not implement the SSO contributor and does not change the existing
Group mapper or reconciler contract.

### Read-only User target selection

After independently authorizing and reading a native User inventory, call
`DirectoryUserMapper.SelectDirectoryUserTarget` with a
`DirectoryUserMappingObservation`. Supply the exact tenant, organization,
provider, connection and mapping version together with the source resource ID
and its **actual observed local User link**. The immutable mapper returns that
link only when every coordinate and configured resource mapping agrees.
Unconfigured resources, different links or source/version mismatches return
`ErrMappingDenied` with no target; malformed input and a zero mapper return
`ErrInvalidMappingInput`.

This read-only profile does not require an admission or withdrawal action to
be selected. It never matches an alias or fabricates a delta, command, source
observation, receipt or checkpoint. It proves mapping policy only, not current
source activity, membership or permission to apply a repair. Formatting and
logging redact both observation and target; implicit serialization is rejected.

## Read-only membership drift classification

`ClassifyDirectoryMembershipDrift` compares explicit source membership evidence
with an observed grant attributed to that exact source. It reports in-sync,
missing-source-grant or unexpected-source-grant state. An independent local
grant is reported separately as `LocalGrant` and never substitutes for a source
grant. Inactive source Users, unproven source evidence and unobserved local
state report conflict, even when no source-attributed grant exists.

Zero or unknown source states and attribution/local flags without a completed
local observation return `ErrInvalidMappingInput` with zero output. The caller
must obtain exact-scope authoritative observations; classification does not
establish freshness, select repair or withdrawal policy, issue commands, or
advance an SSO cursor. Implicit formatting and logging redact observations;
implicit JSON and text serialization return `ErrSensitiveSerialization`.

These selected profiles do not qualify broader SCIM identity provisioning,
global identity suspension/deletion or full organization reconciliation.
