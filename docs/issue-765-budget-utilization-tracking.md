# Budget utilization tracking and event emission

This branch tracks the budget contract work for issue #765: cumulative spend
tracking per epoch and standard event emission for auditable on-chain
visibility.

## Scope

Auditing `contracts/budget/src/lib.rs` and `shared/src/events.rs` against the
issue's acceptance criteria found this already substantially implemented
(Issue #440 and the broader rollover/window work in particular):

- Checked utilization tracking: every spend path (`consume`,
  `check_and_record_spend`, `check_and_record_batch_spend`) accumulates
  `spent` with `astroid_shared::math::safe_add`/`safe_sub`, reporting
  `Error::BUDGET_OVERFLOW` rather than wrapping, and a lapsed period is
  settled (via `window_transition`/`calculate_rollover`) before any new spend
  is measured against the current window.
- Standard event types in `shared/src/events.rs`: `BudgetUtilizationWarning`
  (topic `("budget", "warning")`) fires at most once per configured
  threshold (`BUDGET_UTILIZATION_WARNING_BPS` = 80%/95%) per period, plus the
  existing `budget_consumed`, `budget_exhausted`, `budget_refilled`,
  `budget_rollover` and `budget_window_rolled` events that already give an
  indexer a full, auditable trail of a budget's spend, exhaustion and reset
  across epochs.
- Multi-epoch tracking tests already exist in
  `contracts/budget/src/test.rs`:
  `multi_epoch_rollover_settles_every_window_and_keeps_the_schedule`,
  `multi_period_jump_settles_remnant_and_idle_periods_once`,
  `rollover_preview_matches_transition_for_multi_period_gaps`, and the
  utilization-warning tests
  `utilization_warnings_fire_once_at_each_threshold_440` /
  `utilization_warnings_do_not_repeat_within_a_period_and_rearm_after_rollover_440`.

No functional gap was found, so no new tracking logic or event types were
added on this branch — the existing coverage already demonstrates checked
multi-epoch tracking and event emission, and duplicating it risked the kind
of regression the `#780` precedent (tests removed by a prior PR) warns
against. This file records that verification.

## Verification

```bash
cargo test -p astroid-budget
cargo clippy -p astroid-budget -- -D warnings
```

Current result in this environment: 218 passed, 0 failed; clippy clean.

Closes #765
