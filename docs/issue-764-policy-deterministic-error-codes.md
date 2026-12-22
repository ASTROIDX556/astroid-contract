# Policy deterministic error codes and robust validation

This branch tracks the policy contract work for issue #764: explicit,
deterministic error codes and strict parameter validation for policy rule
creation and updates.

## Scope

`contracts/policy/src/lib.rs` already validates every rule creation/update
entrypoint before touching storage (`register_policy`, `rotate_policy`,
`set_allowance`/`set_recurring_allowance`, `set_agent_spend_limit`,
`set_transfer_window`, …) with `require_positive_amount` /
`require_non_negative_amount` and reports structured, deterministic
`astroid_shared::errors::Error` codes rather than panicking (`PolicyExpired`,
`PolicyDenied`, `PolicyMaxAmountExceeded`, `PolicyConstraintUnmet`, …).

What was missing against the issue's literal acceptance criteria was the two
named error constants it calls out by name — `INVALID_POLICY_LIMIT` and
`EXPIRED_POLICY` — so this branch adds them, following the exact convention
the shared error table already uses for issue-named aliases (e.g.
`BUDGET_OVERFLOW`, `QUORUM_NOT_MET`, `VELOCITY_EXCEEDED`):

- `shared/src/errors.rs`: `Error::INVALID_POLICY_LIMIT` (a named alias of
  `Error::InvalidAmount`, 12) and `Error::EXPIRED_POLICY` (a named alias of
  `Error::PolicyExpired`, 25). Both are wire-identical to their existing
  codes, so no consumer's decoded value changes; the shared error table is
  already past Soroban's 50-case spec limit and exported with
  `#[contracterror(export = false)]`, so a brand-new discriminant was
  avoidable and unnecessary here.
- `shared/src/validation.rs`: a new `require_valid_policy_limit` guard
  (same non-negative range as `require_non_negative_amount`, but reporting
  the policy-specific named code) used at every policy limit/threshold
  validation site: `register_policy`'s `max_amount`, `rotate_policy`'s
  `new_max`, `set_allowance`/`set_recurring_allowance`'s shared
  `store_allowance` limit, and `set_agent_spend_limit`'s per-transaction and
  daily caps.
- `contracts/policy/src/lib.rs`: `PolicyDenialReason::Expired` now maps to
  `Error::EXPIRED_POLICY` instead of the bare `Error::PolicyExpired` constant
  (same value), so `check_transfer`'s expiry refusal reports the explicit
  named code.
- `contracts/policy/src/test.rs`: five new unit tests verifying negative
  policy limits are rejected at `register_policy`, `rotate_policy`,
  `set_allowance` and `set_agent_spend_limit`, and that `check_transfer`
  against an expired policy reports `Error::EXPIRED_POLICY`.

No existing validation, error code or test was removed or changed in
behavior — every edit is additive or a same-value rename.

## Verification

```bash
cargo test -p astroid-policy
cargo clippy -p astroid-policy -- -D warnings
cargo fmt --check
```

Current result in this environment: 224 passed, 0 failed; clippy and fmt
clean.

Closes #764
