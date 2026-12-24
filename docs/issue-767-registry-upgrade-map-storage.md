# Registry upgrade map storage and version validation

This branch tracks the registry contract work for issue #767: the version
upgrade map's storage layout and its version progression checks.

## Scope

Auditing `contracts/registry/src/lib.rs` against the issue's acceptance
criteria found the work already substantially done by prior changes (Issue
#500 and Issue #445 in particular):

- Storage footprint: `VersionRecord` folds the former two-entry `Version` +
  `VersionWasm` pair into one persistent record (address + bound WASM hash),
  halving the writes `register_version` makes and the reads
  `verify_version`/`upgrade_module` need. A reverse index
  (`DataKey::VersionHash`) answers "is this bytecode already published for
  this kind?" in one read instead of a table scan. `VersionLookupCache`
  de-duplicates repeated `(kind, version)` reads within one batch
  invocation.
- Version progression: `resolve_upgrade_target` (shared by `upgrade_module`
  and `register_module_version`) enforces a strict high-water mark —
  `target_version > from_version` or `Error::InvalidUpgradePath` — so a
  module's upgrade path can never repeat or roll back a version. The
  registry's own self-upgrade (`upgrade`) resolves the target hash back
  through the version map and applies the same strict-forward rule against
  `DataKey::RegistryVersion`. `contracts/registry/src/version.rs` carries the
  pure comparison helpers (`validate_transition`, `validate_upgrade_step`)
  with their own unit tests, used by the owner-facing pre-flight
  `validate_version_transition`.
- WASM hash validation: a version can only be registered, committed or moved
  onto when its hash passes `require_valid_wasm_hash` and is approved for the
  kind via `add_approved_wasm`; every error path uses the shared
  `astroid_shared::errors::Error` table (`InvalidUpgradePath`,
  `VersionNotMonotonic`, `CircularUpgrade`, `VersionAlreadyExists`, …).
- Unit tests for upgrade authorization and version sequencing already exist:
  `unauthorized_caller_cannot_modify_upgrade_map`,
  `downgrade_version_registration_is_rejected`,
  `owner_preflight_rejects_repeat_and_downgrade`,
  `multi_admin_and_multisig_module_upgrade_authorization`, plus the
  `version.rs` module tests (`transition_rejects_downgrade_repeat_and_zero`,
  `bounded_step_rejects_an_oversized_jump`, …) and the workspace integration
  tests `tests/src/registry_upgrade.rs` / `registry_batch.rs`.

No functional gap was found, so no new validation or storage layout changes
were made to this contract on this branch — doing so would have risked
duplicating or regressing the existing, passing coverage the cautionary
`#780` precedent warns against. This file records that verification.

## Verification

```bash
cargo test -p astroid-registry
```

Current result in this environment: 182 passed, 0 failed.

Closes #767
