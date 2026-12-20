# Changelog

## Unreleased

- Select explicitly configured Group-role targets from an exact observed
  source edge and actual local User link without manufacturing an effect delta.
  Retain partition/version denial, custom-role policy and implicit redaction.

- Add read-only User target selection from an exact source partition/version,
  resource ID and actual local User link. Reject mismatches without selecting
  admission or withdrawal; preserve immutable mapping and implicit redaction.

- Add read-only configured Group target selection for an exact source
  partition/version and an actual local User link matching the snapshotted
  member mapping. Deny mismatches with no output or effects; protect implicit
  formatting, logging and serialization without changing batch mapping.

- Add explicit ordered mixed mapping for User, Group membership and Group role
  intents. Preserve the original source envelope and fail the entire mapping
  on conflicting policies or an unselected child; leave execution to SSO.

- Add pure read-only membership drift classification that compares exact source
  attribution separately from independent local grants. Inactive, unproven and
  unobserved states remain conflicts; classification grants no repair authority.

- Add an explicit, exact-scope Group role mapper. Retain original child
  commands and require a configured custom role for every selected team.
  No role or authority is inferred from source identifiers.

- Add an opt-in, exact-scope User mapper for explicit organization admission
  and inactive/deleted source withdrawals. Preserve source revisions and child
  commands, snapshot bounded member mappings, and return no partial output
  for denied or unsupported batches. Mapping conveys no execution authority.

- Preserve the exact observed receipt prefix and original error when an
  interrupted directory batch has unobserved children. The partial result
  cannot advance the SSO checkpoint.

- Select exact SCIM Group/User edge mappings for one tenant, organization,
  provider, connection and mapping version. Preserve original ordered
  child IDs. The optional SSO contributor validates authoritative child
  receipts but does not own the command journal or provisioning cursor.
