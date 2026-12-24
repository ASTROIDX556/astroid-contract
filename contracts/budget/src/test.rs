#![cfg(test)]
extern crate std;

use crate::{AssetSpend, Budget, BudgetCheckRequest, BudgetContract, BudgetContractClient, Period};
use astroid_shared::constants::MAX_BATCH_TOKENS;
use astroid_shared::errors::{BudgetError, Error};
use astroid_shared::events::BudgetUtilizationWarning;
use astroid_shared::types::ResourceState;
use soroban_sdk::testutils::Events;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{vec, Address, Env, IntoVal, String, Symbol, Val, Vec};

struct Harness {
    env: Env,
    client: BudgetContractClient<'static>,
    owner: Address,
}

struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 1 } else { seed })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    fn range(&mut self, low: i128, high: i128) -> i128 {
        low + (self.below((high - low + 1) as u64) as i128)
    }
}

fn setup() -> Harness {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_000);
    let contract_id = env.register_contract(None, BudgetContract);
    let client = BudgetContractClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.initialize(&admin);
    let owner = Address::generate(&env);
    Harness { env, client, owner }
}

fn id(env: &Env, s: &str) -> String {
    String::from_str(env, s)
}

#[test]
fn allocate_creates_active_budget() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.limit, 1_000);
    assert_eq!(b.spent, 0);
    assert_eq!(b.state, ResourceState::Active);
    assert!(!b.rollover_enabled);
    assert_eq!(b.rollover_credit, 0);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
}

#[test]
fn duplicate_allocation_fails() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    let res = h.client.try_allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &2_000,
        &Period::None,
        &false,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::AlreadyExists)));
}

#[test]
fn consume_reduces_remaining() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &400);
    assert_eq!(rem, 600);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 600);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 400);
}

#[test]
fn over_budget_consume_fails_budget_exceeded() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &800);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &300);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
    // Spend up to the exact limit is allowed.
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &200);
    assert_eq!(rem, 0);
}

#[test]
fn consume_zero_or_negative_rejected() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &0);
    assert_eq!(res, Err(Ok(BudgetError::InvalidAmount)));
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &-5);
    assert_eq!(res, Err(Ok(BudgetError::InvalidAmount)));
}

#[test]
fn non_owner_cannot_consume() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    let stranger = Address::generate(&h.env);
    let res = h.client.try_consume(&stranger, &id(&h.env, "eng"), &100);
    assert_eq!(res, Err(Ok(BudgetError::Unauthorized)));
}

#[test]
fn reset_clears_spent() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &900);
    h.client.reset(&h.owner, &id(&h.env, "eng"));
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
}

#[test]
fn frozen_budget_rejects_consume() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.freeze(&h.owner, &id(&h.env, "eng"));
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &100);
    assert_eq!(res, Err(Ok(BudgetError::BudgetFrozen)));
    // Unfreeze restores spending.
    h.client.unfreeze(&h.owner, &id(&h.env, "eng"));
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &100);
    assert_eq!(rem, 900);
}

#[test]
fn archived_budget_rejects_consume() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.archive(&h.owner, &id(&h.env, "eng"));
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &100);
    assert_eq!(res, Err(Ok(BudgetError::BudgetArchived)));
}

#[test]
fn daily_budget_auto_resets_after_window() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Daily,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);
    // Exhausted within the window.
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
    // Advance one full day; the window rolls over and spending resets.
    h.env.ledger().set_timestamp(1_000 + 86_400);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &250);
    assert_eq!(rem, 750);
}

#[test]
fn rollover_carries_unspent_into_next_period() {
    let h = setup();
    // Weekly budget with rollover enabled, starting at t=1_000.
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 400);
    // Advance past the weekly window; unspent (400) rolls over into the new period.
    h.env.ledger().set_timestamp(1_000 + 604_800);
    // New effective capacity = base limit (1000) + rollover credit (400) = 1400.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_400);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 400);
    assert_eq!(b.spent, 0);
    // Can now spend up to 1400.
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &1_400);
    assert_eq!(rem, 0);
}

#[test]
fn rollover_disabled_clears_unspent() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);
    h.env.ledger().set_timestamp(1_000 + 604_800);
    // Rollover disabled: unspent is cleared, capacity stays at the base limit.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 0);
}

#[test]
fn explicit_rollover_requires_owner() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);
    // Stranger cannot trigger rollover.
    let stranger = Address::generate(&h.env);
    let res = h.client.try_rollover(&stranger, &id(&h.env, "eng"));
    assert_eq!(res, Err(Ok(Error::Unauthorized)));
    // Owner advances ledger and triggers rollover explicitly.
    h.env.ledger().set_timestamp(1_000 + 604_800);
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_400);
}

#[test]
fn expired_budget_rejects_consume() {
    let h = setup();
    // Expires at t = 10_000.
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &10_000,
    );
    // Before expiry, spending works.
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &100);
    assert_eq!(rem, 900);
    // Past expiry, consumption is rejected.
    h.env.ledger().set_timestamp(20_000);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &100);
    assert_eq!(res, Err(Ok(BudgetError::BudgetExpired)));
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);
}

#[test]
fn expired_budget_rejects_reset_and_set_limit() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &10_000,
    );
    h.env.ledger().set_timestamp(20_000);
    let res = h.client.try_reset(&h.owner, &id(&h.env, "eng"));
    assert_eq!(res, Err(Ok(Error::BudgetExpired)));
    let res = h.client.try_set_limit(&h.owner, &id(&h.env, "eng"), &2_000);
    assert_eq!(res, Err(Ok(Error::BudgetExpired)));
}

#[test]
fn set_limit_below_spent_rejected() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);
    let res = h.client.try_set_limit(&h.owner, &id(&h.env, "eng"), &500);
    assert_eq!(res, Err(Ok(Error::InvalidInput)));
    // Raising the limit works and increases remaining.
    h.client.set_limit(&h.owner, &id(&h.env, "eng"), &2_000);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_400);
}

#[test]
fn transfer_allocation_moves_unspent_limit() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.allocate(
        &h.owner,
        &id(&h.env, "ops"),
        &500,
        &Period::None,
        &false,
        &0,
    );
    h.client
        .transfer_allocation(&h.owner, &id(&h.env, "eng"), &id(&h.env, "ops"), &300);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 700);
    assert_eq!(h.client.remaining(&id(&h.env, "ops")), 800);
}

#[test]
fn transfer_allocation_over_available_fails() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.allocate(
        &h.owner,
        &id(&h.env, "ops"),
        &500,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &900);
    // Only 100 unspent remains in "eng".
    let res =
        h.client
            .try_transfer_allocation(&h.owner, &id(&h.env, "eng"), &id(&h.env, "ops"), &200);
    assert_eq!(res, Err(Ok(Error::BUDGET_TOTAL_EXCEEDED)));
}

#[test]
fn get_missing_budget_fails_not_found() {
    let h = setup();
    let res = h.client.try_get(&id(&h.env, "nope"));
    assert_eq!(res, Err(Ok(Error::NotFound)));
}

// ---------------------------------------------------------------------------
// Recurring allowance hooks
// ---------------------------------------------------------------------------

const DAY: u64 = 86_400;
const WEEK: u64 = 604_800;
const MONTH: u64 = astroid_shared::constants::SECONDS_PER_MONTH;

/// Assert that the canonical `ContractEvent` with the given variant symbol was
/// published during the test (single-topic event = the variant name).
fn assert_event(env: &Env, variant: &str) {
    let want: Val = Symbol::new(env, variant).into_val(env);
    let found = env
        .events()
        .all()
        .iter()
        .any(|(_contract_id, topics, _data)| topics.contains(want));
    assert!(found, "expected ContractEvent::{} to be emitted", variant);
}

/// Allocate a budget under the harness owner with the common defaults.
fn allocate(h: &Harness, budget_id: &str, limit: i128, period: Period, rollover: bool) {
    h.client.allocate(
        &h.owner,
        &id(&h.env, budget_id),
        &limit,
        &period,
        &rollover,
        &0,
    );
}

#[test]
fn several_elapsed_periods_are_all_settled_at_once() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    // Nobody touches the budget for three whole weeks.
    h.env.ledger().set_timestamp(1_000 + 3 * WEEK);

    // Week 1 leaves 400 unspent; weeks 2 and 3 went by entirely unspent and
    // contribute a full base limit each: 400 + 1_000 + 1_000 = 2_400 credit.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000 + 2_400);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 2_400);
    // Rollover does not compound across the gap: the credit is the sum of the
    // per-window parts (see the #246 gap-semantics decision in lib.rs), not a
    // surplus rebased on ever-larger capacity in each lapsed window.
    assert_eq!(b.rollover_credit, 400 + 2 * 1_000);
    assert_ne!(b.rollover_credit, 400 + 2 * 1_400);
    assert_eq!(b.spent, 0);
    // The window is re-anchored to the period boundary, not to "now".
    assert_eq!(b.window_start, 1_000 + 3 * WEEK);
}

#[test]
fn several_elapsed_periods_without_rollover_reset_once() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, false);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    h.env.ledger().set_timestamp(1_000 + 5 * WEEK);
    // No rollover: idle periods accrue nothing, the budget simply starts over.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 0);
    assert_eq!(b.window_start, 1_000 + 5 * WEEK);
}

#[test]
fn windows_do_not_drift_when_transitions_land_mid_period() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);

    // A query part-way through the second day settles day one only, and anchors
    // the window to the day boundary rather than to the moment of the query.
    h.env.ledger().set_timestamp(1_000 + DAY + 100);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    assert_eq!(h.client.get(&id(&h.env, "eng")).window_start, 1_000 + DAY);

    // Because the anchor did not drift, the next reset still falls due on the
    // original schedule.
    h.env.ledger().set_timestamp(1_000 + 2 * DAY);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &10);
    assert_eq!(
        h.client.get(&id(&h.env, "eng")).window_start,
        1_000 + 2 * DAY
    );
}

#[test]
fn consecutive_rollovers_do_not_double_count_credit() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);

    // Week 1 goes by entirely unspent, so the whole base allowance carries as
    // credit and the week-2 capacity is 1_000 + 1_000 = 2_000.
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 2_000);

    // Spend that entire rolled-over capacity during week 2.
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "eng"), &2_000), 0);

    // Nothing is left to carry, so week 3 must fall back to the base limit.
    // Re-adding the prior credit on the transition would leave a phantom 1_000
    // in `rollover_credit` and hand the agent an unearned second allowance.
    h.env.ledger().set_timestamp(1_000 + 2 * WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 0);
    assert_eq!(b.spent, 0);
}

#[test]
fn consecutive_rollovers_carry_only_the_unspent_remainder() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);

    // Week 1 idle -> credit 1_000, so week 2 starts with a 2_000 capacity.
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 2_000);

    // Spend 1_500 of it, leaving 500 to carry into week 3.
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "eng"), &1_500), 500);

    h.env.ledger().set_timestamp(1_000 + 2 * WEEK);
    // Capacity is base 1_000 + remaining 500 = 1_500, not 2_500.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_500);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 500);
}

#[test]
fn multi_period_jump_settles_remnant_and_idle_periods_once() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);

    // Settle week 1 first so a non-zero credit is already in force.
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 2_000);
    assert_eq!(h.client.get(&id(&h.env, "eng")).window_start, 1_000 + WEEK);

    // Jump three more whole weeks untouched. Week 2 contributes its unspent
    // 2_000 capacity; weeks 3 and 4 each contribute a full base limit (1_000).
    h.env.ledger().set_timestamp(1_000 + 4 * WEEK);
    // The check itself settles the jump; `get` then reflects the new state.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 5_000);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 4_000);
    // The window is still anchored to the original weekly boundary.
    assert_eq!(
        h.client.get(&id(&h.env, "eng")).window_start,
        1_000 + 4 * WEEK
    );
}

#[test]
fn rollover_credit_is_clamped_to_its_cap() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    // Cap the accrual at 1_500 so a long idle stretch cannot build up a
    // balance the agent could drain in a single period.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &1_500,
        &0,
    );

    h.env.ledger().set_timestamp(1_000 + 10 * WEEK);
    // Uncapped this would be 10_000; the cap holds it at 1_500.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000 + 1_500);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 1_500);
}

#[test]
fn custom_period_recurs_on_its_configured_interval() {
    let h = setup();
    allocate(&h, "agent", 1_000, Period::None, false);
    // An hourly agent allowance.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "agent"),
        &Period::Custom,
        &3_600,
        &false,
        &0,
        &0,
    );
    let b: Budget = h.client.get(&id(&h.env, "agent"));
    assert_eq!(b.period, Period::Custom);
    assert_eq!(b.period_seconds, 3_600);

    h.client.consume(&h.owner, &id(&h.env, "agent"), &1_000);
    assert_eq!(h.client.remaining(&id(&h.env, "agent")), 0);

    // Just short of the hour the allowance is still exhausted.
    h.env.ledger().set_timestamp(1_000 + 3_599);
    assert_eq!(h.client.remaining(&id(&h.env, "agent")), 0);

    // On the hour it replenishes.
    h.env.ledger().set_timestamp(1_000 + 3_600);
    assert_eq!(h.client.remaining(&id(&h.env, "agent")), 1_000);
}

#[test]
fn custom_period_requires_an_interval() {
    let h = setup();
    allocate(&h, "agent", 1_000, Period::None, false);
    let res = h.client.try_set_recurrence(
        &h.owner,
        &id(&h.env, "agent"),
        &Period::Custom,
        &0,
        &false,
        &0,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));

    let res = h.client.try_set_recurrence(
        &h.owner,
        &id(&h.env, "agent"),
        &Period::Daily,
        &0,
        &true,
        &-1,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));
}

#[test]
fn set_recurrence_settles_the_old_policy_before_switching() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, true);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &400);

    // A day has already turned over when the cadence is changed to weekly.
    h.env.ledger().set_timestamp(1_000 + DAY);
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,
        &0,
    );

    // The reset owed under the daily policy was applied, not discarded.
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.period, Period::Weekly);
    assert_eq!(b.spent, 0);
    assert_eq!(b.rollover_credit, 600);
    // ...and the new cadence counts from the switch.
    assert_eq!(b.window_start, 1_000 + DAY);
}

#[test]
fn set_recurrence_requires_the_owner() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);
    let stranger = Address::generate(&h.env);
    let res = h.client.try_set_recurrence(
        &stranger,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &false,
        &0,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::Unauthorized)));
}

#[test]
fn disabling_rollover_drops_accrued_credit() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &200);
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_800);

    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &false,
        &0,
        &0,
    );
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 0);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
}

#[test]
fn consume_across_a_boundary_spends_the_replenished_allowance() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &900);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &200);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // The disbursement itself evaluates the transition hook, so the very first
    // spend of the new period already sees the replenished allowance.
    h.env.ledger().set_timestamp(1_000 + DAY);
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &200);
    assert_eq!(rem, 800);
}

#[test]
fn rollover_and_reset_events_are_emitted() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);
    h.env.ledger().set_timestamp(1_000 + WEEK);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_event(&h.env, "BudgetUpdated");
}

// ---------------------------------------------------------------------------
// Period transition boundaries (issue #46): the rollover hook must settle
// exactly when — and only when — a boundary is crossed, must settle lazily and
// idempotently off the ledger timestamp, and must never hand out more
// allowance than the budget was actually granted.
// ---------------------------------------------------------------------------

/// One second short of the boundary the old period still stands; on the exact
/// boundary it turns over; one second later the *new* period still stands
/// (no second reset). Every assertion is driven by `env.ledger().timestamp()`.
#[test]
fn daily_window_rolls_on_the_exact_boundary_timestamp() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);

    h.env.ledger().set_timestamp(1_000 + DAY - 1);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 1_000);
    assert_eq!(b.window_start, 1_000);

    // The exact boundary is inclusive: the period turns over at
    // `window_start + window`, not one second later.
    h.env.ledger().set_timestamp(1_000 + DAY);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 0);
    assert_eq!(b.window_start, 1_000 + DAY);

    h.env.ledger().set_timestamp(1_000 + DAY + 1);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    assert_eq!(h.client.get(&id(&h.env, "eng")).window_start, 1_000 + DAY);
}

/// The transition is evaluated lazily: raw storage keeps the old period until
/// a view or a disbursement runs the hook, and running the hook again is a
/// no-op rather than a second reset.
#[test]
fn transitions_settle_lazily_and_idempotently() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, true);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    // Nobody touched the budget a day later: storage still shows period one.
    h.env.ledger().set_timestamp(1_000 + DAY + 100);
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 600);
    assert_eq!(b.window_start, 1_000);

    // First read settles exactly one period and persists it.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_400);
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 0);
    assert_eq!(b.rollover_credit, 400);
    assert_eq!(b.window_start, 1_000 + DAY);

    // Idempotent: a second read changes nothing.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_400);
    assert_eq!(h.client.get(&id(&h.env, "eng")).window_start, 1_000 + DAY);
}

/// Regression: the closing balance *replaces* the carried credit instead of
/// stacking on top of it. Compounding would let an untouched budget inflate
/// its ceiling past everything it was ever granted.
#[test]
fn rollover_credit_does_not_compound_across_consecutive_periods() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    // Period 1 closes with 400 unspent.
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_400);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 400);

    // Period 2 closes untouched: 1_000 fresh + 400 carried = 1_400, never 1_800.
    h.env.ledger().set_timestamp(1_000 + 2 * WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 2_400);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 1_400);

    // Period 3 closes untouched: 1_000 fresh + 1_400 carried = 2_400.
    h.env.ledger().set_timestamp(1_000 + 3 * WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 3_400);
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 2_400);
    assert_eq!(b.spent, 0);
    assert_eq!(b.window_start, 1_000 + 3 * WEEK);

    // The whole carried balance is spendable in one call — and not a unit more.
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "eng"), &3_400), 0);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
}

/// Catch-up across several missed periods on top of an existing credit: every
/// period is settled, idle ones contribute one base limit each, and the window
/// lands on the schedule rather than on the moment of the call.
#[test]
fn catch_up_settles_every_period_when_credit_is_already_carried() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    // Period 1 settles: credit 400, anchored to the first boundary.
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_400);

    // Three more weeks pass untouched: period 2 closes with 1_400 unspent,
    // periods 3 and 4 went by fully unspent and add one base limit each.
    h.env.ledger().set_timestamp(1_000 + 4 * WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000 + 3_400);
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 3_400);
    assert_eq!(b.spent, 0);
    assert_eq!(b.window_start, 1_000 + 4 * WEEK);
}

/// A budget spent to the limit every single period never accrues credit, no
/// matter how many transitions it goes through.
#[test]
fn full_spend_each_period_never_accrues_rollover_credit() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, true);
    for i in 0..5u64 {
        let now = 1_000 + i * DAY;
        h.env.ledger().set_timestamp(now);
        assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
        assert_eq!(h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000), 0);
        let b = h.client.get(&id(&h.env, "eng"));
        assert_eq!(b.rollover_credit, 0);
        assert_eq!(b.window_start, now);
    }
}

/// The cap is re-applied on *every* transition, so settling period by period
/// can never overshoot it the way a long catch-up would.
#[test]
fn rollover_cap_holds_when_periods_are_settled_one_at_a_time() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &1_500,
        &0, // percentage ceiling uncapped
    );
    let expected = [1_000i128, 1_500, 1_500, 1_500, 1_500];
    for (i, credit) in expected.iter().enumerate() {
        h.env.ledger().set_timestamp(1_000 + (i as u64 + 1) * WEEK);
        assert_eq!(
            h.client.remaining(&id(&h.env, "eng")),
            1_000 + *credit,
            "period {} over- or undershot the cap",
            i + 1
        );
        assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, *credit);
    }
}

/// Tightening the cap mid-period can leave `spent` above the new capacity.
/// That shortfall must not be carried as a negative credit — it would pin the
/// budget to a reduced (even negative) ceiling for every period after.
#[test]
fn a_shortfall_is_never_carried_as_negative_credit() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    // Period 1 idle -> credit 1_000, so period 2 has a 2_000 capacity.
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 2_000);
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "eng"), &2_000), 0);

    // The owner tightens the cap to 100 while 2_000 is still spent: the new
    // capacity (1_100) is now below what has already been spent.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &100,
        &0, // percentage ceiling uncapped
    );
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 100);

    // On the next boundary the shortfall carries as zero, so the budget falls
    // back to its base limit instead of carrying a negative allowance.
    h.env.ledger().set_timestamp(1_000 + 2 * WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 0);
    assert_eq!(b.spent, 0);
    assert_eq!(b.window_start, 1_000 + 2 * WEEK);
}

#[test]
fn rollover_carries_unspent_balance_deterministically() {
    // Issue #640: a fully unspent window carries its whole limit, a partly
    // spent one carries only the remainder, and the result is the same on a
    // repeat read at the same ledger time.
    let h = setup();
    allocate(&h, "idle", 1_000, Period::Weekly, true);
    allocate(&h, "busy", 1_000, Period::Weekly, true);
    h.client.consume(&h.owner, &id(&h.env, "busy"), &400);

    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.get(&id(&h.env, "idle")).rollover_credit, 0);
    assert_eq!(h.client.remaining(&id(&h.env, "idle")), 2_000);
    assert_eq!(h.client.remaining(&id(&h.env, "idle")), 2_000);
    assert_eq!(h.client.remaining(&id(&h.env, "busy")), 1_600);
    assert_eq!(h.client.remaining(&id(&h.env, "busy")), 1_600);
}

#[test]
fn monthly_window_resets_on_its_boundary() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Monthly, false);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);

    h.env.ledger().set_timestamp(1_000 + MONTH - 1);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);

    h.env.ledger().set_timestamp(1_000 + MONTH);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    assert_eq!(h.client.get(&id(&h.env, "eng")).window_start, 1_000 + MONTH);
}

/// `Period::None` has no window: the elapsed-time check must be a no-op.
#[test]
fn one_shot_budget_never_rolls_over() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::None, false);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    h.env.ledger().set_timestamp(1_000 + 10 * DAY);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 400);
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 600);
    assert_eq!(b.window_start, 1_000);
}

/// Expiration and a rollover boundary that land on the same timestamp must
/// resolve the same way every time: expiration is checked first, so the budget
/// dies instead of quietly opening a fresh window.
#[test]
fn expiry_at_the_rollover_boundary_wins_deterministically() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Daily,
        &false,
        &(1_000 + DAY),
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);

    h.env.ledger().set_timestamp(1_000 + DAY - 1);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    h.env.ledger().set_timestamp(1_000 + DAY);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BudgetExpired)));
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);
    // No reset was granted: the expired budget still holds its old window.
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 1_000);
    assert_eq!(b.window_start, 1_000);
}

// --- per-asset recurring limits ---

#[test]
fn per_asset_limit_replenishes_on_its_own_window() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    // 100 per hour for this token.
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &100, &3_600);

    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &80);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 20);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &30);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // The hour turns over and the per-asset allowance is whole again.
    h.env.ledger().set_timestamp(1_000 + 3_600);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 100);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &100);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 0);
    let b = h.client.get_asset_budget(&id(&h.env, "eng"), &token);
    assert_eq!(b.window_start, 1_000 + 3_600);
    assert_eq!(b.window_seconds, 3_600);
}

/// Same boundary rule as the envelope budget: the per-asset window turns over
/// on `window_start + window_seconds` exactly, and the anchor stays on that
/// boundary instead of drifting to the moment of the spend.
#[test]
fn per_asset_window_rolls_on_the_exact_boundary_timestamp() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &100, &3_600);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &100);

    h.env.ledger().set_timestamp(1_000 + 3_600 - 1);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 0);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    h.env.ledger().set_timestamp(1_000 + 3_600);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 100);
    let b = h.client.get_asset_budget(&id(&h.env, "eng"), &token);
    assert_eq!(b.spent, 0);
    assert_eq!(b.window_start, 1_000 + 3_600);

    // One second later it is still the same window: no second reset, no drift.
    h.env.ledger().set_timestamp(1_000 + 3_600 + 1);
    let b = h.client.get_asset_budget(&id(&h.env, "eng"), &token);
    assert_eq!(b.window_start, 1_000 + 3_600);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 100);
}

#[test]
fn per_asset_limit_without_a_window_never_resets() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &100, &0);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &100);

    h.env.ledger().set_timestamp(1_000 + 10 * DAY);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 0);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
}

#[test]
fn per_asset_window_catches_up_across_many_periods() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &100, &3_600);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &100);

    // Five hours later the allowance is one period's worth, not five.
    h.env.ledger().set_timestamp(1_000 + 5 * 3_600);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 100);
    let b = h.client.get_asset_budget(&id(&h.env, "eng"), &token);
    assert_eq!(b.window_start, 1_000 + 5 * 3_600);
}

#[test]
fn unknown_asset_budget_is_rejected() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    let res = h.client.try_asset_remaining(&id(&h.env, "eng"), &token);
    assert_eq!(res, Err(Ok(Error::AssetNotAuthorized)));
}

#[test]
fn test_rollover_prevention() {
    let env = Env::default();
    env.mock_all_auths();

    let owner = Address::generate(&env);
    let contract_id = env.register_contract(None, BudgetContract);
    let client = BudgetContractClient::new(&env, &contract_id);

    let token = Address::generate(&env);
    let b_id = soroban_sdk::String::from_str(&env, "b1");

    client.allocate(&owner, &b_id, &1000, &crate::Period::None, &false, &0);
    client.set_budget_limit(&owner, &b_id, &token, &100, &3600); // 1 hour window

    env.ledger().set_timestamp(100);
    client.check_and_record_spend(&owner, &b_id, &token, &60);

    // if they spend 50 more in same window, it should fail
    let res = client.try_check_and_record_spend(&owner, &b_id, &token, &50);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // fast forward 1 hour (3600 seconds)
    env.ledger().set_timestamp(100 + 3600 + 1);

    // Now it should succeed because window resets!
    client.check_and_record_spend(&owner, &b_id, &token, &50);
}

// --- Issue #35: Deficit carryforward tests ---

#[test]
fn deficit_carryforward_allows_overspend() {
    let h = setup();
    h.client.allocate_with_deficit(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &true, // allow_deficit
        &0,
    );
    // Spend beyond the limit — deficit allowed.
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &1_200);
    assert_eq!(rem, -200); // negative remaining = deficit
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert!(b.allow_deficit);
    assert_eq!(b.spent, 1_200);
}

#[test]
fn deficit_carryforward_reduces_next_period() {
    let h = setup();
    h.client.allocate_with_deficit(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &true, // allow_deficit
        &0,
    );
    // Spend 1200 (200 over limit)
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_200);
    // Advance past the weekly window
    h.env.ledger().set_timestamp(1_000 + 604_800);
    // Call remaining to trigger window transition and persist the rollover state
    // Use rollover to trigger the window transition explicitly
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.window_start, 1_000 + 604_800);
    assert_eq!(b.deficit_amount, 200);
    assert_eq!(b.spent, 0);
    // effective_capacity = limit (1000) - deficit (200) = 800
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 800);
    // Can spend up to 800 (1000 - 200 deficit)
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &800);
    assert_eq!(rem, 0);
    // One more unit should fail since effective capacity is exhausted
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
}

#[test]
fn deficit_not_allowed_rejects_overspend() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    // Spending beyond limit should fail without allow_deficit
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1_200);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
}

#[test]
fn deficit_without_period_rejected() {
    let h = setup();
    // Deficit carryforward requires a recurring period
    let res = h.client.try_allocate_with_deficit(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &true, // allow_deficit
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));
}

#[test]
fn deficit_surplus_rollover_combined() {
    let h = setup();
    h.client.allocate_with_deficit(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &true, // allow_deficit
        &0,
    );
    // Spend only 600 — surplus of 400
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);
    h.env.ledger().set_timestamp(1_000 + 604_800);
    // Call remaining to trigger window transition and persist rollover state
    let rem = h.client.remaining(&id(&h.env, "eng"));
    assert_eq!(rem, 1_400);
    // After rollover: deficit=0, rollover_credit=400, spent=0
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.deficit_amount, 0);
    assert_eq!(b.rollover_credit, 400);
    assert_eq!(b.spent, 0);
}

// ---------------------------------------------------------------------------
// Issue #223: near-maximum boundary values. Every arithmetic path touching
// token balances / budget limits must go through the shared checked helpers
// and surface `Error::Overflow` instead of panicking or silently wrapping.
// ---------------------------------------------------------------------------

#[test]
fn allocate_accepts_maximum_limit() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &i128::MAX,
        &Period::None,
        &false,
        &0,
    );
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.limit, i128::MAX);
    // remaining = (limit + 0 credit) - 0 spent: fits exactly, no overflow.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), i128::MAX);
}

#[test]
fn consume_up_to_max_capacity_succeeds() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &i128::MAX,
        &Period::None,
        &false,
        &0,
    );
    // spent = 0 + MAX and remaining = MAX - MAX: both fit exactly.
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &i128::MAX);
    assert_eq!(rem, 0);
}

#[test]
fn consume_beyond_max_capacity_returns_overflow() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &i128::MAX,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &i128::MAX);
    // spent + amount = MAX + 1 overflows i128: checked math returns the
    // contract error instead of a panic or a wrapped value.
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_OVERFLOW)));
}

#[test]
fn release_refunds_the_full_maximum_spend() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &i128::MAX,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &i128::MAX);
    // Refund the whole period's spend: spent = MAX - MAX, remaining = MAX - 0.
    let rem = h.client.release(&h.owner, &id(&h.env, "eng"), &i128::MAX);
    assert_eq!(rem, i128::MAX);
}

#[test]
fn uncapped_rollover_accrual_past_max_returns_overflow() {
    let h = setup();
    // Three whole idle periods accrue 3 * limit, which overflows i128 when
    // limit is ~MAX/2. The uncapped path uses checked math on purpose.
    let limit = i128::MAX / 2;
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &limit,
        &Period::Weekly,
        &true, // rollover_enabled, uncapped (cap = 0)
        &0,
    );
    h.env.ledger().set_timestamp(1_000 + 3 * WEEK);
    let res = h.client.try_rollover(&h.owner, &id(&h.env, "eng"));
    assert_eq!(res, Err(Ok(Error::Overflow)));
}

#[test]
fn capped_rollover_accrual_saturates_instead_of_overflowing() {
    let h = setup();
    // Same near-max setup, but with a cap: the accrual saturates and the
    // credit is clamped to the cap, so the budget stays usable.
    let limit = i128::MAX / 2;
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &limit,
        &Period::Weekly,
        &true,
        &0,
    );
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &limit, // rollover_cap
        &0,     // percentage ceiling uncapped
    );
    h.env.ledger().set_timestamp(1_000 + 3 * WEEK);
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, limit);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 2 * limit);
}

#[test]
fn rollover_accrual_of_second_idle_period_overflows() {
    let h = setup();
    // Two whole idle periods accrue credit + limit = 2 * (MAX - 5), which
    // overflows i128 on the checked accrual path.
    let limit = i128::MAX - 5;
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &limit,
        &Period::Weekly,
        &true,
        &0,
    );
    h.env.ledger().set_timestamp(1_000 + 2 * WEEK);
    let res = h.client.try_rollover(&h.owner, &id(&h.env, "eng"));
    assert_eq!(res, Err(Ok(Error::Overflow)));
}

#[test]
fn remaining_with_max_limit_and_credit_returns_overflow() {
    let h = setup();
    // Rollover itself succeeds (credit = MAX - 10 fits), but the next
    // capacity computation limit + credit = MAX + (MAX - 10) overflows and
    // must surface as the contract error, not a wrapped value.
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &i128::MAX,
        &Period::Weekly,
        &true,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &10);
    h.env.ledger().set_timestamp(1_000 + WEEK);
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    let res = h.client.try_remaining(&id(&h.env, "eng"));
    assert_eq!(res, Err(Ok(Error::Overflow)));
}

#[test]
fn deficit_remaining_near_max_stays_negative_and_checked() {
    let h = setup();
    let limit = i128::MAX - 1_000;
    h.client.allocate_with_deficit(
        &h.owner,
        &id(&h.env, "eng"),
        &limit,
        &Period::Weekly,
        &true,
        &true, // allow_deficit
        &0,
    );
    // Overspend into a deficit: remaining = (MAX - 1_000) - MAX = -1_000.
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &i128::MAX);
    assert_eq!(rem, -1_000);
    // The transition carries the deficit; next period's remaining is
    // (limit - deficit) - spent = (MAX - 1_000) - 1_000 - 0 = MAX - 2_000.
    h.env.ledger().set_timestamp(1_000 + WEEK);
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.deficit_amount, 1_000);
    assert_eq!(b.spent, 0);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), i128::MAX - 2_000);
}

#[test]
fn transfer_allocation_past_max_returns_overflow() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "src"),
        &(i128::MAX - 10),
        &Period::None,
        &false,
        &0,
    );
    h.client.allocate(
        &h.owner,
        &id(&h.env, "dst"),
        &(i128::MAX - 10),
        &Period::None,
        &false,
        &0,
    );
    // First hop fills dst exactly to i128::MAX.
    h.client
        .transfer_allocation(&h.owner, &id(&h.env, "src"), &id(&h.env, "dst"), &10);
    assert_eq!(h.client.remaining(&id(&h.env, "dst")), i128::MAX);
    // A further increase of dst.limit would overflow: checked math rejects it.
    let res =
        h.client
            .try_transfer_allocation(&h.owner, &id(&h.env, "src"), &id(&h.env, "dst"), &20);
    assert_eq!(res, Err(Ok(Error::BUDGET_OVERFLOW)));
    // Atomic: dst is untouched by the failed transfer.
    assert_eq!(h.client.remaining(&id(&h.env, "dst")), i128::MAX);
    assert_eq!(h.client.remaining(&id(&h.env, "src")), i128::MAX - 20);
}

#[test]
fn per_asset_spend_past_max_returns_overflow() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &i128::MAX, &0);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &i128::MAX);
    // spent + amount = MAX + 1 overflows the i128 spent counter.
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_OVERFLOW)));
    // The spend was not recorded.
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 0);
}

// ---------------------------------------------------------------------------
// Issue #246: budget window expiration checks and rollover logic.
// ---------------------------------------------------------------------------

/// Sanity-check the boundary rule at the helper level (no storage access: the
/// helper is a pure predicate over the caller's instant and the stored window).
#[test]
fn window_expiration_helper_matches_the_transition_boundary() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &100);

    let budget = h.client.get(&id(&h.env, "eng"));

    // Well inside the window: not lapsed.
    assert!(!crate::BudgetContract::is_window_expired(&budget, 1_000 + DAY - 1).unwrap());

    // The boundary itself: the window end is *exclusive*, so the first instant
    // at-or-after `start + window` counts as expired.
    assert!(crate::BudgetContract::is_window_expired(&budget, 1_000 + DAY).unwrap());
}

#[test]
fn window_rolls_over_at_exactly_the_boundary_timestamp() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);

    // One second before the boundary the allowance is still exhausted...
    h.env.ledger().set_timestamp(1_000 + DAY - 1);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // ...and at the boundary itself the window is already expired: the very
    // first timestamp at-or-after `start + window` belongs to the next window.
    h.env.ledger().set_timestamp(1_000 + DAY);
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(rem, 999);
    // Re-anchored to the period boundary, not to `now` (equal here anyway).
    assert_eq!(h.client.get(&id(&h.env, "eng")).window_start, 1_000 + DAY);
}

#[test]
fn rollover_at_exactly_the_max_percentage_cap_is_allowed() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    // Exactly 25% of the 1_000 base limit (2_500 bps).
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0, // absolute cap uncapped
        &2_500,
    );

    h.client.consume(&h.owner, &id(&h.env, "eng"), &750); // 250 unspent
    h.env.ledger().set_timestamp(1_000 + WEEK);
    // Unspent 250 is exactly 25% of the limit: the boundary is inclusive.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_250);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 250);
}

#[test]
fn rollover_under_the_max_percentage_cap_carries_in_full() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    // 10% cap (1_000 bps) on a 1_000 limit -> 100 units of credit.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0, // absolute cap uncapped
        &1_000,
    );

    h.client.consume(&h.owner, &id(&h.env, "eng"), &950); // 50 unspent
    h.env.ledger().set_timestamp(1_000 + WEEK);
    // 50 < 100: the whole unspent remainder rolls over untouched.
    // (`remaining` evaluates the lazy transition hook and persists it.)
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_050);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 50);
}

#[test]
fn rollover_over_the_max_percentage_cap_is_clamped() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    // 25% cap (2_500 bps) on a 1_000 limit -> 250 units of credit.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0, // absolute cap uncapped
        &2_500,
    );

    h.client.consume(&h.owner, &id(&h.env, "eng"), &100); // 900 unspent
    h.env.ledger().set_timestamp(1_000 + WEEK);
    // 900 unspent would blow past the cap; the credit is clamped to 250.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_250);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 250);
}

#[test]
fn percentage_cap_tightens_a_looser_absolute_cap() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    // Absolute cap 1_500, percentage cap 10% (100): effective cap = 100.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &1_500, // absolute cap
        &1_000, // 10% of the limit
    );

    h.client.consume(&h.owner, &id(&h.env, "eng"), &100); // 900 unspent
    h.env.ledger().set_timestamp(1_000 + WEEK);
    // The tighter percentage ceiling wins over the looser absolute one.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_100);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 100);
}

#[test]
fn absolute_cap_tightens_a_looser_percentage_cap() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    // Absolute cap 300, percentage cap 50% (500): effective cap = 300.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &300,   // absolute cap
        &5_000, // 50% of the limit
    );

    h.client.consume(&h.owner, &id(&h.env, "eng"), &100); // 900 unspent
    h.env.ledger().set_timestamp(1_000 + WEEK);
    // The tighter absolute ceiling wins over the looser percentage one.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_300);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 300);
}

#[test]
fn rollover_max_bps_of_100_or_more_is_rejected() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    // 100% would not bound anything, so the boundary itself is invalid.
    let res = h.client.try_set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,
        &10_000,
    );
    assert_eq!(res, Err(Ok(Error::InvalidRolloverConfig)));
    // Strictly greater is rejected too, and no state was written.
    let res = h.client.try_set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,
        &20_000,
    );
    assert_eq!(res, Err(Ok(Error::InvalidRolloverConfig)));
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_max_bps, 0);
}

#[test]
fn invalid_rollover_configurations_return_deterministic_error() {
    let h = setup();
    let budget_id = id(&h.env, "eng");
    let token = Address::generate(&h.env);

    let res = h.client.try_allocate_with_rollover(
        &h.owner,
        &id(&h.env, "bad-allocate"),
        &1_000,
        &Period::Daily,
        &true,
        &10_001,
        &500,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidRolloverConfig)));

    allocate(&h, "eng", 1_000, Period::Daily, true);
    let res = h
        .client
        .try_set_rollover_config(&h.owner, &budget_id, &true, &10_001, &500);
    assert_eq!(res, Err(Ok(Error::InvalidRolloverConfig)));

    let res = h.client.try_set_budget_limit_with_rollover(
        &h.owner, &budget_id, &token, &1_000, &3_600, &true, &10_001, &500,
    );
    assert_eq!(res, Err(Ok(Error::InvalidRolloverConfig)));

    h.client
        .set_budget_limit(&h.owner, &budget_id, &token, &100, &3_600);
    let res = h
        .client
        .try_set_asset_rollover_config(&h.owner, &budget_id, &token, &true, &10_001, &500);
    assert_eq!(res, Err(Ok(Error::InvalidRolloverConfig)));

    assert_eq!(h.client.get(&budget_id).rollover_bps, 10_000);
    assert_eq!(h.client.get(&budget_id).rollover_max_bps, 0);
}

#[test]
fn negative_rollover_max_bps_is_rejected() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    let res = h.client.try_set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,
        &-1,
    );
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));
}

#[test]
fn multi_window_gap_does_not_compound_rollover() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    // Ten whole windows pass with no activity in between.
    h.env.ledger().set_timestamp(1_000 + 10 * WEEK);
    // Only the immediately preceding window contributes its unspent
    // remainder (400) and each fully idle window contributes one base limit:
    // 400 + 9 * 1_000 = 9_400 — *not* the compounded 4_000 + 9 * 1_400.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000 + 9_400);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 9_400);
}

#[test]
fn multi_window_gap_applies_rollover_percentage_to_idle_periods() {
    let h = setup();
    let budget_id = id(&h.env, "partial-rollover");
    h.client.allocate_with_rollover(
        &h.owner,
        &budget_id,
        &1_000,
        &Period::Weekly,
        &true,
        &5_000,
        &0,
        &0,
    );
    h.client.consume(&h.owner, &budget_id, &600);

    h.env.ledger().set_timestamp(1_000 + 3 * WEEK);
    // Carry 50% of the closing remainder (400) and 50% of each
    // fully idle period's base limit (2 * 500).
    assert_eq!(h.client.remaining(&budget_id), 2_200);
    assert_eq!(h.client.get(&budget_id).rollover_credit, 1_200);
}

#[test]
fn percentage_cap_bounds_a_multi_window_gap() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0, // absolute cap uncapped
        &2_500,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    h.env.ledger().set_timestamp(1_000 + 10 * WEEK);
    // Uncapped-credit-wise the gap would accrue 400 + 9 * 1_000; the 25%
    // percentage cap holds the credit at 250 across the whole gap.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_250);
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 250);
}

#[test]
fn large_balance_percentage_accrual_saturates_at_the_cap_not_overflow() {
    let h = setup();
    // Pathological near-i128::MAX balance with a percentage cap: computing
    // limit * bps overflows a raw i128 product, but the checked arithmetic
    // routes the accrual through saturating fallbacks instead of panicking or
    // silently wrapping.
    let limit = i128::MAX - 5;
    allocate(&h, "eng", limit, Period::Weekly, true);
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &limit, // absolute cap = one base limit
        &5_000, // and 50% of the limit
    );

    h.env.ledger().set_timestamp(1_000 + 5 * WEEK);
    // The effective cap is min(limit, limit/2) = 50% of the limit; the accrual
    // saturates at that cap rather than overflowing. (Calling `remaining` here
    // would legitimately surface Error::Overflow — limit + limit/2 no longer
    // fits i128 — so the explicit `rollover` entry settles and persists the
    // window, and only the stored credit is asserted.)
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    let expected = limit / 2;
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, expected);
}

#[test]
fn capacity_beyond_i128_max_surfaces_overflow_not_wrapping() {
    let h = setup();
    // Near-max limit with a percentage cap: the cap itself is computed
    // exactly (limit/4 fits), the rollover succeeds, but the *effective
    // capacity* limit + limit/4 no longer fits i128. The checked addition in
    // the allowance view must surface Error::Overflow instead of a wrapped
    // value or a panic.
    let limit = i128::MAX - 5;
    allocate(&h, "eng", limit, Period::Weekly, true);
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,     // absolute cap uncapped
        &2_500, // 25% of the limit
    );

    h.env.ledger().set_timestamp(1_000 + WEEK);
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    // The percentage cap was applied exactly: floor(limit * 2_500 / 10_000).
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, limit / 4);
    // limit + limit/4 overflows i128: the allowance view reports the
    // contract error rather than wrapping to a negative number.
    let res = h.client.try_remaining(&id(&h.env, "eng"));
    assert_eq!(res, Err(Ok(Error::Overflow)));
}

// ---------------------------------------------------------------------------
// Deterministic validation (issue #325)
// ---------------------------------------------------------------------------

#[test]
fn zero_per_asset_limit_rejects_every_spend() {
    let h = setup();
    let res = h.client.try_allocate(
        &h.owner,
        &id(&h.env, "closed"),
        &0,
        &Period::None,
        &false,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));
}

#[test]
fn exact_limit_match_is_allowed_and_one_more_is_not() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::None, false);
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000), 0);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
    assert_eq!(h.client.get(&id(&h.env, "eng")).spent, 1_000);
}

#[test]
fn negative_limits_are_rejected_everywhere() {
    let h = setup();
    let res = h
        .client
        .try_allocate(&h.owner, &id(&h.env, "neg"), &-1, &Period::None, &false, &0);
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));

    allocate(&h, "eng", 1_000, Period::None, false);
    let res = h.client.try_set_limit(&h.owner, &id(&h.env, "eng"), &-1);
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));

    let token = Address::generate(&h.env);
    let res = h
        .client
        .try_set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &-1, &0);
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));
    // Rejected before any state was written.
    assert_eq!(h.client.get(&id(&h.env, "eng")).limit, 1_000);
}

#[test]
fn allocation_with_past_expiry_is_rejected() {
    let h = setup();
    // `setup` pins the ledger at t = 1_000.
    for expires_at in [1u64, 999, 1_000] {
        let res = h.client.try_allocate(
            &h.owner,
            &id(&h.env, "stale"),
            &1_000,
            &Period::None,
            &false,
            &expires_at,
        );
        assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));
    }
    // A future expiry (and 0 = never) are accepted.
    allocate(&h, "never", 1_000, Period::None, false);
    h.client.allocate(
        &h.owner,
        &id(&h.env, "soon"),
        &1_000,
        &Period::None,
        &false,
        &1_001,
    );
}

#[test]
fn scheduled_budget_rejects_spending_until_its_start_and_expires_at_boundary() {
    let h = setup();
    h.client.allocate_scheduled(
        &h.owner,
        &id(&h.env, "scheduled"),
        &1_000,
        &Period::None,
        &false,
        &2_000,
        &3_000,
    );
    assert_eq!(h.client.get(&id(&h.env, "scheduled")).window_start, 2_000);
    assert_eq!(h.client.remaining(&id(&h.env, "scheduled")), 0);

    h.env.ledger().set_timestamp(1_999);
    assert_eq!(
        h.client.try_consume(&h.owner, &id(&h.env, "scheduled"), &1),
        Err(Ok(BudgetError::BudgetNotActive))
    );

    h.env.ledger().set_timestamp(2_000);
    assert_eq!(h.client.remaining(&id(&h.env, "scheduled")), 1_000);
    assert_eq!(
        h.client.consume(&h.owner, &id(&h.env, "scheduled"), &250),
        750
    );

    h.env.ledger().set_timestamp(3_000);
    assert_eq!(
        h.client.try_consume(&h.owner, &id(&h.env, "scheduled"), &1),
        Err(Ok(BudgetError::BudgetExpired))
    );
}

#[test]
fn scheduled_budget_with_past_or_current_start_is_immediately_active() {
    let h = setup();
    for (budget_id, start_at) in [("past", 999), ("current", 1_000)] {
        h.client.allocate_scheduled(
            &h.owner,
            &id(&h.env, budget_id),
            &100,
            &Period::None,
            &false,
            &start_at,
            &0,
        );
        assert_eq!(h.client.consume(&h.owner, &id(&h.env, budget_id), &40), 60);
    }
}

#[test]
fn scheduled_budget_blocks_per_asset_spending_until_start() {
    let h = setup();
    let token = Address::generate(&h.env);
    h.client.allocate_scheduled(
        &h.owner,
        &id(&h.env, "scheduled_asset"),
        &1_000,
        &Period::None,
        &false,
        &2_000,
        &0,
    );
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "scheduled_asset"), &token, &500, &0);
    assert_eq!(
        h.client
            .get_asset_budget(&id(&h.env, "scheduled_asset"), &token)
            .window_start,
        2_000
    );
    assert_eq!(
        h.client
            .asset_remaining(&id(&h.env, "scheduled_asset"), &token),
        0
    );

    h.env.ledger().set_timestamp(1_999);
    assert_eq!(
        h.client
            .try_check_and_record_spend(&h.owner, &id(&h.env, "scheduled_asset"), &token, &100,),
        Err(Ok(BudgetError::BudgetNotActive))
    );

    h.env.ledger().set_timestamp(2_000);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "scheduled_asset"), &token, &100);
    assert_eq!(
        h.client
            .asset_remaining(&id(&h.env, "scheduled_asset"), &token),
        400
    );
}

#[test]
fn scheduled_custom_budget_can_be_configured_without_moving_its_start() {
    let h = setup();
    h.client.allocate_scheduled(
        &h.owner,
        &id(&h.env, "scheduled_custom"),
        &1_000,
        &Period::Custom,
        &false,
        &2_000,
        &0,
    );
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "scheduled_custom"),
        &Period::Custom,
        &3_600,
        &false,
        &0,
        &0,
    );
    assert_eq!(
        h.client.get(&id(&h.env, "scheduled_custom")).window_start,
        2_000
    );

    h.env.ledger().set_timestamp(2_000);
    assert_eq!(
        h.client
            .consume(&h.owner, &id(&h.env, "scheduled_custom"), &100),
        900
    );
}

#[test]
fn scheduled_budget_rejects_expiry_at_or_before_start() {
    let h = setup();
    for expires_at in [1_000, 1_999, 2_000] {
        let result = h.client.try_allocate_scheduled(
            &h.owner,
            &id(&h.env, "invalid_schedule"),
            &100,
            &Period::None,
            &false,
            &2_000,
            &expires_at,
        );
        assert_eq!(result, Err(Ok(Error::InvalidTimeWindow)));
    }
}

#[test]
fn overflowing_spend_returns_overflow_not_panic() {
    let h = setup();
    allocate(&h, "max", i128::MAX, Period::None, false);
    h.client.consume(&h.owner, &id(&h.env, "max"), &i128::MAX);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "max"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_OVERFLOW)));
}

#[test]
fn overflowing_reallocation_returns_overflow() {
    let h = setup();
    allocate(&h, "full", i128::MAX, Period::None, false);
    allocate(&h, "spare", 10, Period::None, false);
    let res =
        h.client
            .try_transfer_allocation(&h.owner, &id(&h.env, "spare"), &id(&h.env, "full"), &10);
    assert_eq!(res, Err(Ok(Error::BUDGET_OVERFLOW)));
    // Neither side changed.
    assert_eq!(h.client.get(&id(&h.env, "spare")).limit, 10);
    assert_eq!(h.client.get(&id(&h.env, "full")).limit, i128::MAX);
}

#[test]
fn non_owner_cannot_change_limits() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::None, false);
    let stranger = Address::generate(&h.env);
    let res = h
        .client
        .try_set_limit(&stranger, &id(&h.env, "eng"), &5_000);
    assert_eq!(res, Err(Ok(Error::Unauthorized)));
    let res = h.client.try_release(&stranger, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(Error::Unauthorized)));
}

#[test]
fn archived_budget_rejects_administrative_changes() {
    let h = setup();
    allocate(&h, "old", 1_000, Period::Daily, false);
    h.client.archive(&h.owner, &id(&h.env, "old"));
    let res = h.client.try_set_limit(&h.owner, &id(&h.env, "old"), &2_000);
    assert_eq!(res, Err(Ok(Error::BudgetArchived)));
    let res = h.client.try_reset(&h.owner, &id(&h.env, "old"));
    assert_eq!(res, Err(Ok(Error::BudgetArchived)));
    let res = h.client.try_rollover(&h.owner, &id(&h.env, "old"));
    assert_eq!(res, Err(Ok(Error::BudgetArchived)));
    assert_eq!(h.client.get(&id(&h.env, "old")).limit, 1_000);
}

#[test]
fn expired_budget_rejects_release_and_per_asset_activity() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "exp"),
        &1_000,
        &Period::None,
        &false,
        &2_000,
    );
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "exp"), &token, &500, &0);
    h.client.consume(&h.owner, &id(&h.env, "exp"), &100);
    allocate(&h, "live", 1_000, Period::None, false);

    h.env.ledger().set_timestamp(2_000);
    let res = h.client.try_release(&h.owner, &id(&h.env, "exp"), &50);
    assert_eq!(res, Err(Ok(Error::BudgetExpired)));
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "exp"), &token, &10);
    assert_eq!(res, Err(Ok(BudgetError::BudgetExpired)));
    let res = h
        .client
        .try_set_budget_limit(&h.owner, &id(&h.env, "exp"), &token, &900, &0);
    assert_eq!(res, Err(Ok(Error::BudgetExpired)));
    let res =
        h.client
            .try_transfer_allocation(&h.owner, &id(&h.env, "live"), &id(&h.env, "exp"), &10);
    assert_eq!(res, Err(Ok(Error::BudgetExpired)));
    assert_eq!(h.client.get(&id(&h.env, "exp")).spent, 100);
}

#[test]
fn release_reports_the_same_remaining_as_the_view() {
    let h = setup();
    h.client.allocate_with_deficit(
        &h.owner,
        &id(&h.env, "agent"),
        &1_000,
        &Period::Daily,
        &false,
        &true,
        &0,
    );
    // First overspend is allowed and becomes next period's deficit.
    h.client.consume(&h.owner, &id(&h.env, "agent"), &1_500);
    h.env.ledger().set_timestamp(1_000 + 86_400);
    h.client.consume(&h.owner, &id(&h.env, "agent"), &200);

    let after_release = h.client.release(&h.owner, &id(&h.env, "agent"), &100);
    assert_eq!(after_release, h.client.remaining(&id(&h.env, "agent")));
    // limit 1_000 - deficit 500 - spent 100
    assert_eq!(after_release, 400);
}

// ---------------------------------------------------------------------------
// Rollover calculation helper (Issue #313)
// ---------------------------------------------------------------------------

/// The pure calculation surfaced through `rollover_preview`.
#[test]
fn rollover_preview_reports_carry_periods_and_due_flag() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);

    // Before the boundary the window is not yet due and the carry is the
    // credit already banked (none).
    let outcome = h.client.rollover_preview(&id(&h.env, "eng"));
    assert!(!outcome.is_due);
    assert_eq!(outcome.periods, 0);
    assert_eq!(outcome.carry_over, 0);

    // At the boundary the unspent 400 is what moves into the next period.
    h.env.ledger().set_timestamp(1_000 + WEEK);
    let outcome = h.client.rollover_preview(&id(&h.env, "eng"));
    assert!(outcome.is_due);
    assert_eq!(outcome.periods, 1);
    assert_eq!(outcome.carry_over, 400);

    // Consuming the preview transitions the budget to exactly that state.
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    let b = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 400);
    assert_eq!(b.spent, 0);
    assert_eq!(b.window_start, 1_000 + WEEK);
}

#[test]
fn rollover_preview_matches_transition_for_multi_period_gaps() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,
        &0,
    );
    // 300 spent, then three whole periods idle: the remainder (700) plus two
    // fully idle periods at the base limit (2 x 1_000) settle in one step.
    h.client.consume(&h.owner, &id(&h.env, "eng"), &300);
    h.env.ledger().set_timestamp(1_000 + 3 * WEEK);

    let outcome = h.client.rollover_preview(&id(&h.env, "eng"));
    assert_eq!(outcome.periods, 3);
    assert_eq!(outcome.carry_over, 700 + 2 * 1_000);

    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    assert_eq!(
        h.client.get(&id(&h.env, "eng")).rollover_credit,
        outcome.carry_over
    );
}

#[test]
fn rollover_preview_clamps_to_absolute_cap() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    // Absolute cap of 500: a 900 unspent remainder carries only 500.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &500,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &100);
    h.env.ledger().set_timestamp(1_000 + WEEK);

    let outcome = h.client.rollover_preview(&id(&h.env, "eng"));
    assert_eq!(outcome.carry_over, 500);

    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 500);
}

#[test]
fn rollover_preview_clamps_to_percentage_cap() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    // 25% of the 1_000 limit = 250: the tighter of the two bounds wins even
    // though the absolute cap would allow more.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,
        &2_500,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &100);
    h.env.ledger().set_timestamp(1_000 + WEEK);

    let outcome = h.client.rollover_preview(&id(&h.env, "eng"));
    assert_eq!(outcome.carry_over, 250);
}

#[test]
fn rollover_preview_zero_carry_when_rollover_disabled() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &400);
    h.env.ledger().set_timestamp(1_000 + WEEK);

    // The window is due but the unspent remainder is dropped.
    let outcome = h.client.rollover_preview(&id(&h.env, "eng"));
    assert!(outcome.is_due);
    assert_eq!(outcome.carry_over, 0);

    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    assert_eq!(h.client.get(&id(&h.env, "eng")).rollover_credit, 0);
}

#[test]
fn rollover_preview_reports_deficit_as_negative_carry() {
    let h = setup();
    h.client.allocate_with_deficit(
        &h.owner,
        &id(&h.env, "agent"),
        &1_000,
        &Period::Daily,
        &false,
        &true,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "agent"), &1_500);
    h.env.ledger().set_timestamp(1_000 + DAY);

    // The over-spend is what crosses the boundary — carried as a deficit,
    // so the preview reports it negative and no surplus is banked.
    let outcome = h.client.rollover_preview(&id(&h.env, "agent"));
    assert!(outcome.is_due);
    assert_eq!(outcome.carry_over, -500);

    h.client.rollover(&h.owner, &id(&h.env, "agent"));
    let b = h.client.get(&id(&h.env, "agent"));
    assert_eq!(b.deficit_amount, 500);
    assert_eq!(b.rollover_credit, 0);
}

// ---------------------------------------------------------------------------
// Multi-token allowance validation (issue #294)
// ---------------------------------------------------------------------------

fn asset_spend(_env: &Env, token: &Address, amount: i128) -> AssetSpend {
    AssetSpend {
        token: token.clone(),
        amount,
    }
}

#[test]
fn batch_spend_records_multiple_tokens_atomically() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let usdc = Address::generate(&h.env);
    let xlm = Address::generate(&h.env);
    let euro = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &usdc, &500, &0);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &xlm, &1_000, &3_600);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &euro, &200, &0);

    let batch = vec![
        &h.env,
        asset_spend(&h.env, &usdc, 100),
        asset_spend(&h.env, &xlm, 300),
        asset_spend(&h.env, &euro, 50),
    ];
    h.client
        .check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &batch);

    // Each token tracks its own spent counter inside its own window.
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &usdc), 400);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &xlm), 700);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &euro), 150);
    // The token-agnostic budget is untouched by per-asset spends.
    assert_eq!(h.client.get(&id(&h.env, "eng")).spent, 0);
}

#[test]
fn batch_spend_rejects_the_whole_batch_when_one_leg_exceeds() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let usdc = Address::generate(&h.env);
    let xlm = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &usdc, &500, &0);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &xlm, &500, &0);

    // The second leg breaches; the first leg must not be recorded either.
    let batch = vec![
        &h.env,
        asset_spend(&h.env, &usdc, 100),
        asset_spend(&h.env, &xlm, 600),
    ];
    let res = h
        .client
        .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &batch);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &usdc), 500);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &xlm), 500);

    // All-within-limits legs go through and emit one event per token.
    let ok = vec![
        &h.env,
        asset_spend(&h.env, &usdc, 100),
        asset_spend(&h.env, &xlm, 500),
    ];
    h.client
        .check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &ok);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &usdc), 400);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &xlm), 0);
}

#[test]
fn batch_spend_rejects_unknown_and_duplicate_tokens() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let usdc = Address::generate(&h.env);
    let stranger = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &usdc, &500, &0);

    // An unregistered token is refused before any state is touched.
    let with_stranger = vec![
        &h.env,
        asset_spend(&h.env, &usdc, 100),
        asset_spend(&h.env, &stranger, 10),
    ];
    let res =
        h.client
            .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &with_stranger);
    assert_eq!(res, Err(Ok(BudgetError::AssetNotAuthorized)));
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &usdc), 500);

    // The same token twice would validate each leg against a stale counter,
    // letting 300 + 300 slip past a 500 cap — rejected outright.
    let duplicated = vec![
        &h.env,
        asset_spend(&h.env, &usdc, 300),
        asset_spend(&h.env, &usdc, 300),
    ];
    let res = h
        .client
        .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &duplicated);
    assert_eq!(res, Err(Ok(BudgetError::InvalidInput)));
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &usdc), 500);
}

#[test]
fn batch_spend_rejects_empty_oversized_and_nonpositive_legs() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let usdc = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &usdc, &500, &0);

    // Empty batch.
    let empty: Vec<AssetSpend> = Vec::new(&h.env);
    let res = h
        .client
        .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &empty);
    assert_eq!(res, Err(Ok(BudgetError::InvalidInput)));

    // Batches beyond MAX_BATCH_TOKENS are capped for cost predictability.
    let mut oversized: Vec<AssetSpend> = Vec::new(&h.env);
    for _ in 0..=MAX_BATCH_TOKENS {
        oversized.push_back(asset_spend(&h.env, &usdc, 1));
    }
    let res = h
        .client
        .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &oversized);
    assert_eq!(res, Err(Ok(BudgetError::InvalidInput)));

    // Zero and negative amounts are refused before anything is validated.
    for bad in [0i128, -5] {
        let batch = vec![&h.env, asset_spend(&h.env, &usdc, bad)];
        let res = h
            .client
            .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &batch);
        assert_eq!(res, Err(Ok(BudgetError::InvalidAmount)));
    }
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &usdc), 500);
}

#[test]
fn batch_spend_enforces_aggregate_window_consumption() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let usdc = Address::generate(&h.env);
    let xlm = Address::generate(&h.env);
    // Both tokens share a one-hour window.
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &usdc, &300, &3_600);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &xlm, &300, &3_600);

    let first = vec![
        &h.env,
        asset_spend(&h.env, &usdc, 250),
        asset_spend(&h.env, &xlm, 250),
    ];
    h.client
        .check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &first);

    // Same window: only 50 more per token fits, individually or in a batch.
    let second = vec![
        &h.env,
        asset_spend(&h.env, &usdc, 50),
        asset_spend(&h.env, &xlm, 50),
    ];
    h.client
        .check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &second);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &usdc), 0);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &xlm), 0);

    let over = vec![
        &h.env,
        asset_spend(&h.env, &usdc, 1),
        asset_spend(&h.env, &xlm, 1),
    ];
    let res = h
        .client
        .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &over);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // A fresh window replenishes every registered token at once.
    h.env.ledger().set_timestamp(1_000 + 3_600);
    h.client
        .check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &first);
}

#[test]
fn batch_spend_still_settles_windows_and_rejects_frozen_or_expired() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::Weekly, false);
    let usdc = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &usdc, &500, &3_600);

    // A due per-asset window reset is settled as part of validation.
    h.env.ledger().set_timestamp(1_000 + 3_600);
    let batch = vec![&h.env, asset_spend(&h.env, &usdc, 500)];
    h.client
        .check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &batch);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &usdc), 0);

    // A frozen budget refuses the batch with the same code as a single spend.
    h.client.freeze(&h.owner, &id(&h.env, "eng"));
    let res = h
        .client
        .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "eng"), &batch);
    assert_eq!(res, Err(Ok(BudgetError::BudgetFrozen)));
    h.client.unfreeze(&h.owner, &id(&h.env, "eng"));

    // An expired budget refuses the batch too.
    h.client.allocate(
        &h.owner,
        &id(&h.env, "tmp"),
        &100,
        &Period::None,
        &false,
        &(1_000 + DAY),
    );
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "tmp"), &usdc, &100, &0);
    h.env.ledger().set_timestamp(1_000 + DAY + 1);
    let res = h.client.try_check_and_record_batch_spend(
        &h.owner,
        &id(&h.env, "tmp"),
        &vec![&h.env, asset_spend(&h.env, &usdc, 1)],
    );
    assert_eq!(res, Err(Ok(BudgetError::BudgetExpired)));

    // Only the owner can drive the batch.
    let intruder = Address::generate(&h.env);
    let res = h.client.try_check_and_record_batch_spend(
        &intruder,
        &id(&h.env, "eng"),
        &vec![&h.env, asset_spend(&h.env, &usdc, 1)],
    );
    assert_eq!(res, Err(Ok(BudgetError::Unauthorized)));
}

// Issue #236: deterministic validation for amount allocations and period
// eligibility.
//
// The zero/negative amount guards already existed, but the two creation
// entrypoints that reach `allocate_at` without a `limit` of their own were not
// exercised, and the deficit-carryforward guard tested only `Period::None` —
// not `Period::Custom`, which is equally non-recurring until `set_recurrence`
// supplies an interval.
// ---------------------------------------------------------------------------

#[test]
fn deficit_is_rejected_on_every_non_recurring_period() {
    let h = setup();
    // `window_of` returns `None` for both, and `allocate_at` now asks that same
    // predicate, so neither can be admitted with a deficit policy.
    for (name, period) in [("none", Period::None), ("custom", Period::Custom)] {
        let res = h.client.try_allocate_with_deficit(
            &h.owner,
            &id(&h.env, name),
            &1_000,
            &period,
            &false,
            &true, // allow_deficit
            &0,
        );
        assert_eq!(
            res,
            Err(Ok(Error::InvalidTimeWindow)),
            "period {:?}",
            period
        );
        // Nothing was written by the rejection.
        let res = h.client.try_get(&id(&h.env, name));
        assert_eq!(res, Err(Ok(Error::NotFound)), "period {:?}", period);
    }
}

#[test]
fn deficit_remains_available_on_every_recurring_period() {
    let h = setup();
    // The other side of the guard: rejecting `Custom` must not take the fixed
    // cadences with it.
    for (name, period, window) in [
        ("daily", Period::Daily, 86_400u64),
        ("weekly", Period::Weekly, 604_800),
        ("monthly", Period::Monthly, 2_592_000),
    ] {
        let bid = id(&h.env, name);
        h.client
            .allocate_with_deficit(&h.owner, &bid, &1_000, &period, &false, &true, &0);
        // The first overspend is admitted; the deficit is only booked once the
        // window actually turns over, so the ledger has to reach the boundary.
        assert_eq!(
            h.client.consume(&h.owner, &bid, &1_200),
            -200,
            "{:?}",
            period
        );
        // Anchored on the stored window rather than a fixed timestamp, since
        // each iteration allocates at the ledger's current time.
        let start = h.client.get(&bid).window_start;
        h.env.ledger().set_timestamp(start + window);
        h.client.rollover(&h.owner, &bid);
        let b: Budget = h.client.get(&bid);
        assert_eq!(b.deficit_amount, 200, "period {:?}", period);
        assert_eq!(b.spent, 0, "period {:?}", period);
        // The deficit is repaid out of the next period's capacity.
        assert_eq!(h.client.remaining(&bid), 800, "period {:?}", period);
    }
}

#[test]
fn a_custom_period_budget_cannot_accrue_an_unrepayable_deficit() {
    let h = setup();
    let bid = id(&h.env, "eng");
    // A `Custom` budget with no interval never rolls over, so an admitted
    // deficit would have no window to be repaid from: `window_transition`
    // returns before its deficit branch, leaving `deficit_amount` at 0 while
    // `spent` runs past the limit, and `consume` keeps granting the overspend
    // on `allow_deficit && deficit_amount == 0`. Rejecting the combination is
    // what stops `remaining` from falling without bound.
    let res = h.client.try_allocate_with_deficit(
        &h.owner,
        &bid,
        &1_000,
        &Period::Custom,
        &false,
        &true,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));
    // A `Custom` budget without a deficit policy is still creatable and still
    // recurs once `set_recurrence` supplies an interval.
    allocate(&h, "custom", 1_000, Period::Custom, false);
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "custom"),
        &Period::Custom,
        &3_600,
        &false,
        &0,
        &0,
    );
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "custom"), &1_000), 0);
    h.env.ledger().set_timestamp(1_000 + 3_600);
    assert_eq!(h.client.remaining(&id(&h.env, "custom")), 1_000);
}

#[test]
fn negative_limits_are_rejected_on_every_creation_entrypoint() {
    let h = setup();
    let res = h.client.try_allocate_with_deficit(
        &h.owner,
        &id(&h.env, "a"),
        &-1,
        &Period::Weekly,
        &false,
        &true,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));

    let res = h.client.try_allocate_scheduled(
        &h.owner,
        &id(&h.env, "b"),
        &-1,
        &Period::None,
        &false,
        &2_000,
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));

    // The scheduled entrypoint's own period overlap rule still applies, and is
    // checked independently of the amount.
    let res = h.client.try_allocate_scheduled(
        &h.owner,
        &id(&h.env, "c"),
        &1_000,
        &Period::None,
        &false,
        &2_000,
        &2_000,
    );
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));

    for bid in ["a", "b", "c"] {
        let res = h.client.try_get(&id(&h.env, bid));
        assert_eq!(res, Err(Ok(Error::NotFound)), "budget {} created", bid);
    }
}

#[test]
fn negative_and_zero_caps_and_limits_are_rejected_consistently() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);
    let token = Address::generate(&h.env);

    // `rollover_cap`, like `rollover_max_bps`, is non-negative: a negative cap
    // would make `apply_cap` clamp credit to a negative bound.
    let res = h.client.try_set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Daily,
        &0,
        &true,
        &-1, // rollover_cap
        &0,
    );
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));
    // 0 is the documented "uncapped" sentinel and stays valid.
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Daily,
        &0,
        &true,
        &0,
        &0,
    );

    // A zero limit is a valid, closed budget — it rejects spends rather than
    // failing to be created.
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &0, &3_600);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // A zero limit with no window is the one-shot form; still closed, still
    // creatable.
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &0, &0);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
}

#[test]
fn allocate_with_rollover_accepts_zero_uncapped_settings() {
    let h = setup();
    let budget_id = id(&h.env, "zero-rollover");

    h.client.allocate_with_rollover(
        &h.owner,
        &budget_id,
        &1_000,
        &Period::Daily,
        &true,
        &0,
        &0,
        &0,
    );

    let budget = h.client.get(&budget_id);
    assert_eq!(budget.rollover_bps, 0);
    assert_eq!(budget.rollover_cap, 0);
}

// ---------------------------------------------------------------------------
// AI Agent Sliding Window Budget Tracking & Rate Limiting Tests
// ---------------------------------------------------------------------------

#[test]
fn ai_agent_sliding_window_rate_limiting_and_consumption_tracking() {
    let h = setup();
    let agent_budget_id = id(&h.env, "ai_agent_treasury");
    let limit = 5_000i128;

    // Allocate budget for autonomous AI agent with daily sliding window
    allocate(&h, "ai_agent_treasury", limit, Period::Daily, false);

    // Agent performs smaller incremental spends within active sliding window
    assert_eq!(h.client.consume(&h.owner, &agent_budget_id, &1_500), 3_500);
    assert_eq!(h.client.consume(&h.owner, &agent_budget_id, &2_000), 1_500);
    assert_eq!(h.client.consume(&h.owner, &agent_budget_id, &1_500), 0);

    // Total spent equals limit (5_000). Further spending breaches the window
    // limit and returns BUDGET_DAILY_LIMIT_EXCEEDED.
    let res = h.client.try_consume(&h.owner, &agent_budget_id, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // Advance ledger timestamp past the 24-hour sliding window boundary
    h.env.ledger().set_timestamp(1_000 + DAY);

    // Sliding window auto-resets consumption totals and restores full allowance
    assert_eq!(h.client.remaining(&agent_budget_id), limit);
    let rem = h.client.consume(&h.owner, &agent_budget_id, &2_500);
    assert_eq!(rem, 2_500);
}

#[test]
fn ai_agent_sliding_window_custom_interval_rate_limiting() {
    let h = setup();
    let agent_budget_id = id(&h.env, "ai_agent_hourly");
    let limit = 1_000i128;
    let hourly_window = 3_600u64;

    // Allocate custom budget and configure 1-hour recurring window
    allocate(&h, "ai_agent_hourly", limit, Period::None, false);
    h.client.set_recurrence(
        &h.owner,
        &agent_budget_id,
        &Period::Custom,
        &hourly_window,
        &false,
        &0,
        &0,
    );

    // Agent spends up to limit inside the 1-hour window
    assert_eq!(h.client.consume(&h.owner, &agent_budget_id, &600), 400);
    assert_eq!(h.client.consume(&h.owner, &agent_budget_id, &400), 0);

    // Spend exceeding limit is rejected with deterministic BudgetExceeded error
    let res = h.client.try_consume(&h.owner, &agent_budget_id, &100);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // 59 minutes later (still within sliding window): spend still rejected
    h.env.ledger().set_timestamp(1_000 + 3_540);
    let res = h.client.try_consume(&h.owner, &agent_budget_id, &100);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // Exactly on the 1-hour boundary (3,600s): sliding window resets spend counter
    h.env.ledger().set_timestamp(1_000 + hourly_window);
    assert_eq!(h.client.remaining(&agent_budget_id), limit);
    assert_eq!(h.client.consume(&h.owner, &agent_budget_id, &500), 500);
}

// ---------------------------------------------------------------------------
// Issue #232: Budget rollover accounting tests
// ---------------------------------------------------------------------------

#[test]
fn budget_rollover_with_custom_percentage_and_cap() {
    let h = setup();
    let budget_id = id(&h.env, "agent-rollover");
    let limit = 1_000i128;
    let period = Period::Daily;
    let window = 86_400u64;
    let rollover_bps = 5_000i128; // 50%
    let max_rollover_cap = 300i128;

    // Allocate budget with 50% rollover and 300 cap
    h.client.allocate_with_rollover(
        &h.owner,
        &budget_id,
        &limit,
        &period,
        &true,
        &rollover_bps,
        &max_rollover_cap,
        &0,
    );

    // Period 1: Spend 400. Unspent = 600.
    assert_eq!(h.client.consume(&h.owner, &budget_id, &400), 600);
    assert_eq!(h.client.remaining(&budget_id), 600);

    // Advance to Period 2:
    // Unspent: 600. 50% of 600 = 300. Cap = 300. Clamped to min(300, 300) = 300.
    // Fresh allowance = limit (1000) + rollover (300) = 1300.
    h.env.ledger().set_timestamp(1_000 + window);
    assert_eq!(h.client.remaining(&budget_id), 1_300);
    let b: Budget = h.client.get(&budget_id);
    assert_eq!(b.rollover_credit, 300);

    // Can spend up to 1_300 in period 2
    assert_eq!(h.client.consume(&h.owner, &budget_id, &1_000), 300);
    assert_eq!(h.client.consume(&h.owner, &budget_id, &300), 0);
    let res = h.client.try_consume(&h.owner, &budget_id, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
}

#[test]
fn budget_rollover_percentage_below_cap() {
    let h = setup();
    let budget_id = id(&h.env, "agent-bps-below-cap");
    let limit = 1_000i128;
    let period = Period::Daily;
    let window = 86_400u64;
    let rollover_bps = 2_500i128; // 25%
    let max_rollover_cap = 500i128;

    h.client.allocate_with_rollover(
        &h.owner,
        &budget_id,
        &limit,
        &period,
        &true,
        &rollover_bps,
        &max_rollover_cap,
        &0,
    );

    // Spend 200 => Unspent = 800
    assert_eq!(h.client.consume(&h.owner, &budget_id, &200), 800);

    // Period 2: 25% of 800 = 200. Cap is 500. 200 < 500, so credit is 200.
    h.env.ledger().set_timestamp(1_000 + window);
    assert_eq!(h.client.remaining(&budget_id), 1_200);
    let b: Budget = h.client.get(&budget_id);
    assert_eq!(b.rollover_credit, 200);
}

#[test]
fn budget_rollover_clamped_by_cap() {
    let h = setup();
    let budget_id = id(&h.env, "agent-bps-clamped");
    let limit = 1_000i128;
    let period = Period::Daily;
    let window = 86_400u64;
    let rollover_bps = 5_000i128; // 50%
    let max_rollover_cap = 200i128;

    h.client.allocate_with_rollover(
        &h.owner,
        &budget_id,
        &limit,
        &period,
        &true,
        &rollover_bps,
        &max_rollover_cap,
        &0,
    );

    // Spend 200 => Unspent = 800
    assert_eq!(h.client.consume(&h.owner, &budget_id, &200), 800);

    // Period 2: 50% of 800 = 400. Cap is 200. 400 > 200 => clamped to 200.
    h.env.ledger().set_timestamp(1_000 + window);
    assert_eq!(h.client.remaining(&budget_id), 1_200);
    let b: Budget = h.client.get(&budget_id);
    assert_eq!(b.rollover_credit, 200);
}

#[test]
fn budget_rollover_zero_unspent_and_zero_bps() {
    let h = setup();
    let budget_id = id(&h.env, "agent-zero-bps");
    let limit = 1_000i128;
    let period = Period::Daily;
    let window = 86_400u64;

    // Rollover enabled but bps = 0
    h.client
        .allocate_with_rollover(&h.owner, &budget_id, &limit, &period, &true, &0, &500, &0);

    // Spend 200 => unspent = 800
    h.client.consume(&h.owner, &budget_id, &200);
    h.env.ledger().set_timestamp(1_000 + window);

    // 0 bps => 0 credit
    assert_eq!(h.client.remaining(&budget_id), 1_000);
    let b: Budget = h.client.get(&budget_id);
    assert_eq!(b.rollover_credit, 0);
}

#[test]
fn rollover_preview_non_recurring_budget_is_never_due() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &true,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &400);
    h.env.ledger().set_timestamp(1_000 + 30 * DAY);

    let outcome = h.client.rollover_preview(&id(&h.env, "eng"));
    assert!(!outcome.is_due);
    assert_eq!(outcome.periods, 0);
    // A one-shot budget carries nothing between periods.
    assert_eq!(outcome.carry_over, 0);
}

#[test]
fn rollover_preview_remaining_stays_consistent_across_transition() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &0,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);
    // Remaining before the boundary is plain: limit - spent.
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 400);

    h.env.ledger().set_timestamp(1_000 + WEEK);
    // After the boundary the preview's carry becomes the new capacity
    // (base limit + banked credit), with the spent counter cleared.
    let outcome = h.client.rollover_preview(&id(&h.env, "eng"));
    h.client.rollover(&h.owner, &id(&h.env, "eng"));
    assert_eq!(
        h.client.remaining(&id(&h.env, "eng")),
        1_000 + outcome.carry_over
    );
}

#[test]
fn rollover_preview_unknown_budget_is_not_found() {
    let h = setup();
    let res = h.client.try_rollover_preview(&id(&h.env, "ghost"));
    assert_eq!(res, Err(Ok(Error::NotFound)));
}

#[test]
fn rollover_preview_expired_budget_is_rejected() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &2_000,
    );
    h.env.ledger().set_timestamp(2_000);
    let res = h.client.try_rollover_preview(&id(&h.env, "eng"));
    assert_eq!(res, Err(Ok(Error::BudgetExpired)));
}

#[test]
fn multiple_period_rollovers_simulation() {
    let h = setup();
    let budget_id = id(&h.env, "agent-multi-period");
    let limit = 1_000i128;
    let period = Period::Daily;
    let window = 86_400u64;
    let rollover_bps = 5_000i128; // 50%
    let max_rollover_cap = 400i128;

    h.client.allocate_with_rollover(
        &h.owner,
        &budget_id,
        &limit,
        &period,
        &true,
        &rollover_bps,
        &max_rollover_cap,
        &0,
    );

    // --- Period 1 (t = 1_000) ---
    // Capacity = 1_000. Spend 400. Unspent = 600.
    assert_eq!(h.client.consume(&h.owner, &budget_id, &400), 600);

    // --- Period 2 (t = 1_000 + 86_400) ---
    // Rollover = min(600 * 50%, 400) = 300.
    // Capacity = 1_000 + 300 = 1_300.
    h.env.ledger().set_timestamp(1_000 + window);
    assert_eq!(h.client.remaining(&budget_id), 1_300);
    // Spend 500. Remaining unspent = 1_300 - 500 = 800.
    assert_eq!(h.client.consume(&h.owner, &budget_id, &500), 800);

    // --- Period 3 (t = 1_000 + 2 * 86_400) ---
    // Rollover = min(800 * 50%, 400) = min(400, 400) = 400.
    // Capacity = 1_000 + 400 = 1_400.
    h.env.ledger().set_timestamp(1_000 + 2 * window);
    assert_eq!(h.client.remaining(&budget_id), 1_400);
    let b: Budget = h.client.get(&budget_id);
    assert_eq!(b.rollover_credit, 400);

    // Spend 1_400 in full
    assert_eq!(h.client.consume(&h.owner, &budget_id, &1_400), 0);
    assert_eq!(
        h.client.try_consume(&h.owner, &budget_id, &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );

    // --- Period 4 (t = 1_000 + 3 * 86_400) ---
    // Unspent was 0 => Rollover = 0.
    // Capacity = 1_000.
    h.env.ledger().set_timestamp(1_000 + 3 * window);
    assert_eq!(h.client.remaining(&budget_id), 1_000);
    let b: Budget = h.client.get(&budget_id);
    assert_eq!(b.rollover_credit, 0);
}

#[test]
fn set_rollover_config_dynamically() {
    let h = setup();
    let budget_id = id(&h.env, "agent-dynamic-rollover");
    let limit = 1_000i128;
    let period = Period::Daily;
    let window = 86_400u64;

    // Initially allocate without rollover
    h.client
        .allocate(&h.owner, &budget_id, &limit, &period, &false, &0);

    // Dynamically enable rollover with 40% (4_000 bps) and cap 300
    h.client
        .set_rollover_config(&h.owner, &budget_id, &true, &4_000, &300);

    // Spend 500 => Unspent = 500
    h.client.consume(&h.owner, &budget_id, &500);

    // Advance to Period 2: 40% of 500 = 200. Cap = 300.
    h.env.ledger().set_timestamp(1_000 + window);
    assert_eq!(h.client.remaining(&budget_id), 1_200);
    let b: Budget = h.client.get(&budget_id);
    assert_eq!(b.rollover_credit, 200);
    assert_eq!(b.rollover_bps, 4_000);
    assert_eq!(b.rollover_cap, 300);
}

#[test]
fn per_asset_budget_rollover_accounting() {
    let h = setup();
    let budget_id = id(&h.env, "asset-rollover-test");
    let token = Address::generate(&h.env);
    let limit = 1_000i128;
    let window_seconds = 86_400u64;

    h.client
        .allocate(&h.owner, &budget_id, &10_000, &Period::Daily, &false, &0);

    // Set asset budget with 50% rollover and 300 cap
    h.client.set_budget_limit_with_rollover(
        &h.owner,
        &budget_id,
        &token,
        &limit,
        &window_seconds,
        &true,
        &5_000,
        &300,
    );

    // Spend 400 of 1000 => unspent = 600
    h.client
        .check_and_record_spend(&h.owner, &budget_id, &token, &400);
    assert_eq!(h.client.asset_remaining(&budget_id, &token), 600);

    // Advance to next window
    // 50% of 600 = 300 (cap is 300) => credit = 300
    // Total capacity = 1_000 + 300 = 1_300
    h.env.ledger().set_timestamp(1_000 + window_seconds);
    assert_eq!(h.client.asset_remaining(&budget_id, &token), 1_300);
    let ab = h.client.get_asset_budget(&budget_id, &token);
    assert_eq!(ab.rollover_credit, 300);
    assert_eq!(ab.spent, 0);

    // Spend full 1300
    h.client
        .check_and_record_spend(&h.owner, &budget_id, &token, &1_300);
    assert_eq!(h.client.asset_remaining(&budget_id, &token), 0);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &budget_id, &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // Next window: unspent was 0 => credit = 0, capacity = 1_000
    h.env.ledger().set_timestamp(1_000 + 2 * window_seconds);
    assert_eq!(h.client.asset_remaining(&budget_id, &token), 1_000);
    let ab = h.client.get_asset_budget(&budget_id, &token);
    assert_eq!(ab.rollover_credit, 0);
}

// ---------------------------------------------------------------------------
// Issue #215 — expenditure tracking, limit enforcement and deterministic
// refusals across every spend entrypoint.
// ---------------------------------------------------------------------------

/// The cumulative expenditure of a period lives in persistent storage and is
/// readable across invocations: each authorized spend adds to the stored
/// `spent` counter, the remaining headroom shrinks by the same amount, and the
/// period boundary resets the ledger for the next window.
#[test]
fn cumulative_expenditure_is_tracked_per_period_in_persistent_storage() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);

    // Several spend requests accumulate into one per-period ledger.
    h.client.consume(&h.owner, &id(&h.env, "eng"), &100);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &250);
    assert_eq!(h.client.get(&id(&h.env, "eng")).spent, 350);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 650);

    // A later invocation reads the same persisted totals and can drive the
    // ledger to its exact ceiling.
    h.client.consume(&h.owner, &id(&h.env, "eng"), &650);
    assert_eq!(h.client.get(&id(&h.env, "eng")).spent, 1_000);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);

    // The period boundary resets the stored ledger: the view settles the
    // transition and persists it, so the record itself reads a fresh period.
    h.env.ledger().set_timestamp(1_000 + DAY);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    assert_eq!(h.client.get(&id(&h.env, "eng")).spent, 0);
}

/// Storage updates are transactional: an over-limit request is refused with
/// the deterministic `BudgetExceeded` code and never moves the stored ledger,
/// on the aggregate envelope, the per-asset allowance or a batch alike.
#[test]
fn a_refused_spend_leaves_the_period_ledger_untouched() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::None, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &500, &0);

    h.client.consume(&h.owner, &id(&h.env, "eng"), &800);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &400);

    // Over-limit attempts on every entrypoint are refused with the same code.
    assert_eq!(
        h.client.try_consume(&h.owner, &id(&h.env, "eng"), &300),
        Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED))
    );
    assert_eq!(
        h.client
            .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &200),
        Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED))
    );
    assert_eq!(
        h.client.try_check_and_record_batch_spend(
            &h.owner,
            &id(&h.env, "eng"),
            &vec![&h.env, asset_spend(&h.env, &token, 200)],
        ),
        Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED))
    );

    // Nothing was persisted by any of the refusals: the ledgers still hold
    // exactly the authorized totals and the original headroom.
    assert_eq!(h.client.get(&id(&h.env, "eng")).spent, 800);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 200);
    assert_eq!(
        h.client.get_asset_budget(&id(&h.env, "eng"), &token).spent,
        400
    );
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 100);
}

/// An exhausted envelope refuses every spend path with one deterministic code
/// and only admits spending again once its window has rolled and replenished.
#[test]
fn limit_exhaustion_blocks_every_spend_path_until_the_window_rolls() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &100, &3_600);

    // Exhaust both the aggregate envelope and the per-asset allowance.
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &100);

    // One more unit is refused identically by every entrypoint.
    assert_eq!(
        h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );
    assert_eq!(
        h.client
            .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );
    assert_eq!(
        h.client.try_check_and_record_batch_spend(
            &h.owner,
            &id(&h.env, "eng"),
            &vec![&h.env, asset_spend(&h.env, &token, 1)],
        ),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );

    // The per-asset window rolls and replenishes; spending works again, and
    // the fresh allowance is itself enforced to the unit.
    h.env.ledger().set_timestamp(1_000 + 3_600);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &100);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 0);
    assert_eq!(
        h.client
            .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );
    // The aggregate envelope is on its own weekly window: still exhausted.
    assert_eq!(
        h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );
}

/// The same over-limit request on the same ledger yields the same refusal
/// every time, and repeated refusals never erode the headroom actually left.
#[test]
fn over_limit_refusals_are_deterministic_across_attempts() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);

    for _ in 0..3 {
        assert_eq!(
            h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1_001),
            Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
        );
    }
    assert_eq!(h.client.get(&id(&h.env, "eng")).spent, 0);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);

    // The exact ceiling is still spendable — one unit of headroom means one
    // unit more than the limit is refused, exactly at the boundary.
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000), 0);
    assert_eq!(
        h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );
}

/// The batch entrypoint honours a scheduled budget's start gate exactly like
/// the single-spend paths: before the inclusive start every attempt reports
/// the distinct `BudgetNotActive` code and records nothing, and at the start
/// instant all paths open together.
#[test]
fn batch_spend_respects_a_scheduled_budgets_start_gate() {
    let h = setup();
    h.client.allocate_scheduled(
        &h.owner,
        &id(&h.env, "scheduled"),
        &1_000,
        &Period::None,
        &false,
        &2_000,
        &0,
    );
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "scheduled"), &token, &500, &0);

    h.env.ledger().set_timestamp(1_999);
    let batch = vec![&h.env, asset_spend(&h.env, &token, 100)];
    assert_eq!(
        h.client
            .try_check_and_record_batch_spend(&h.owner, &id(&h.env, "scheduled"), &batch),
        Err(Ok(BudgetError::BudgetNotActive))
    );
    assert_eq!(
        h.client
            .try_check_and_record_spend(&h.owner, &id(&h.env, "scheduled"), &token, &100),
        Err(Ok(BudgetError::BudgetNotActive))
    );
    // Neither attempt recorded anything.
    assert_eq!(
        h.client
            .get_asset_budget(&id(&h.env, "scheduled"), &token)
            .spent,
        0
    );

    // At the start instant both paths open together.
    h.env.ledger().set_timestamp(2_000);
    h.client
        .check_and_record_batch_spend(&h.owner, &id(&h.env, "scheduled"), &batch);
    assert_eq!(
        h.client
            .get_asset_budget(&id(&h.env, "scheduled"), &token)
            .spent,
        100
    );
    assert_eq!(
        h.client.asset_remaining(&id(&h.env, "scheduled"), &token),
        400
    );
}

// ---------------------------------------------------------------------------
// Funding, exhaustion & replenishment events (Issue #475)
// ---------------------------------------------------------------------------

/// Data payloads of every `("budget", <action>)` event published by the most
/// recent invocation.
fn budget_events(env: &Env, action: &str) -> std::vec::Vec<Val> {
    let ns: Val = Symbol::new(env, "budget").into_val(env);
    let act: Val = Symbol::new(env, action).into_val(env);
    env.events()
        .all()
        .iter()
        .filter(|(_c, topics, _d)| topics.len() == 2 && topics.contains(ns) && topics.contains(act))
        .map(|(_c, _t, data)| data)
        .collect()
}

#[test]
fn fund_tops_up_the_current_period_and_emits_replenish() {
    let h = setup();
    allocate(&h, "ops", 1_000, Period::Daily, false);
    h.client.consume(&h.owner, &id(&h.env, "ops"), &1_000);
    assert_eq!(h.client.remaining(&id(&h.env, "ops")), 0);

    let new_limit = h.client.fund(&h.owner, &id(&h.env, "ops"), &500);
    let replenish = budget_events(&h.env, "replenish");
    assert_eq!(budget_events(&h.env, "funded").len(), 1);
    assert_eq!(replenish.len(), 1);
    let (bid, token, available): (String, Option<Address>, i128) = replenish[0].into_val(&h.env);
    assert_eq!(bid, id(&h.env, "ops"));
    assert_eq!(token, None);
    assert_eq!(available, 500);

    assert_eq!(new_limit, 1_500);
    assert_eq!(h.client.get(&id(&h.env, "ops")).limit, 1_500);
    assert_eq!(h.client.remaining(&id(&h.env, "ops")), 500);
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "ops"), &500), 0);
}

#[test]
fn fund_is_owner_gated_and_validates_amount() {
    let h = setup();
    allocate(&h, "ops", 1_000, Period::None, false);
    let stranger = Address::generate(&h.env);
    assert_eq!(
        h.client.try_fund(&stranger, &id(&h.env, "ops"), &100),
        Err(Ok(Error::Unauthorized))
    );
    for bad in [0_i128, -1] {
        assert_eq!(
            h.client.try_fund(&h.owner, &id(&h.env, "ops"), &bad),
            Err(Ok(Error::InvalidAmount))
        );
    }
    assert_eq!(
        h.client.try_fund(&h.owner, &id(&h.env, "missing"), &100),
        Err(Ok(Error::NotFound))
    );
    h.client.archive(&h.owner, &id(&h.env, "ops"));
    assert_eq!(
        h.client.try_fund(&h.owner, &id(&h.env, "ops"), &100),
        Err(Ok(Error::BudgetArchived))
    );
}

#[test]
fn fund_overflow_is_reported_not_wrapped() {
    let h = setup();
    allocate(&h, "ops", i128::MAX, Period::None, false);
    assert_eq!(
        h.client.try_fund(&h.owner, &id(&h.env, "ops"), &1),
        Err(Ok(Error::BUDGET_OVERFLOW))
    );
    assert_eq!(h.client.get(&id(&h.env, "ops")).limit, i128::MAX);
}

/// A spend that drains the period publishes a durable `exhausted` event; one
/// that leaves headroom does not.
#[test]
fn spend_that_drains_the_budget_emits_exhausted() {
    let h = setup();
    allocate(&h, "agent", 1_000, Period::Daily, false);

    h.client.consume(&h.owner, &id(&h.env, "agent"), &400);
    assert!(budget_events(&h.env, "exhausted").is_empty());

    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "agent"), &600), 0);
    let ev = budget_events(&h.env, "exhausted");
    assert_eq!(ev.len(), 1);
    let (bid, token, spent, capacity): (String, Option<Address>, i128, i128) =
        ev[0].into_val(&h.env);
    assert_eq!(bid, id(&h.env, "agent"));
    assert_eq!(token, None);
    assert_eq!(spent, 1_000);
    assert_eq!(capacity, 1_000);

    // Further spend is refused with the dedicated window-limit code and does
    // not move the counter.
    assert_eq!(
        h.client.try_consume(&h.owner, &id(&h.env, "agent"), &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );
    assert_eq!(
        BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED as u32,
        Error::BUDGET_DAILY_LIMIT_EXCEEDED as u32
    );
    assert_eq!(h.client.get(&id(&h.env, "agent")).spent, 1_000);
}

/// Exhaust a daily budget, cross the boundary, and the next spend first
/// replenishes the window (with an event) and then succeeds.
#[test]
fn rollover_after_exhaustion_emits_replenish_and_restores_allowance() {
    let h = setup();
    allocate(&h, "agent", 1_000, Period::Daily, false);
    h.client.consume(&h.owner, &id(&h.env, "agent"), &1_000);

    h.env.ledger().set_timestamp(1_000 + DAY - 1);
    assert_eq!(
        h.client.try_consume(&h.owner, &id(&h.env, "agent"), &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );

    h.env.ledger().set_timestamp(1_000 + DAY);
    assert_eq!(h.client.consume(&h.owner, &id(&h.env, "agent"), &250), 750);
    let ev = budget_events(&h.env, "replenish");
    assert_eq!(ev.len(), 1);
    let (_bid, token, available): (String, Option<Address>, i128) = ev[0].into_val(&h.env);
    assert_eq!(token, None);
    assert_eq!(available, 1_000);

    // The next window re-arms the full allowance again.
    h.env.ledger().set_timestamp(1_000 + 2 * DAY);
    assert_eq!(h.client.remaining(&id(&h.env, "agent")), 1_000);
}

#[test]
fn per_asset_limit_emits_exhausted_and_replenish() {
    let h = setup();
    allocate(&h, "agent", 10_000, Period::None, false);
    let usdc = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "agent"), &usdc, &300, &DAY);

    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "agent"), &usdc, &300);
    let ev = budget_events(&h.env, "exhausted");
    assert_eq!(ev.len(), 1);
    let (_bid, token, spent, capacity): (String, Option<Address>, i128, i128) =
        ev[0].into_val(&h.env);
    assert_eq!(token, Some(usdc.clone()));
    assert_eq!((spent, capacity), (300, 300));
    assert_eq!(
        h.client
            .try_check_and_record_spend(&h.owner, &id(&h.env, "agent"), &usdc, &1),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );

    h.env.ledger().set_timestamp(1_000 + DAY);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "agent"), &usdc, &100);
    let ev = budget_events(&h.env, "replenish");
    assert_eq!(ev.len(), 1);
    let (_bid, token, available): (String, Option<Address>, i128) = ev[0].into_val(&h.env);
    assert_eq!(token, Some(usdc));
    assert_eq!(available, 300);
}

/// Regression: the batch path used to check each leg against the bare limit,
/// refusing a spend of banked rollover credit that the single-leg path
/// accepts. Both paths now share one ceiling.
#[test]
fn batch_spend_honours_rollover_credit_like_single_spend() {
    let h = setup();
    allocate(&h, "agent", 100_000, Period::None, false);
    let usdc = Address::generate(&h.env);
    let xlm = Address::generate(&h.env);
    for token in [&usdc, &xlm] {
        h.client.set_budget_limit_with_rollover(
            &h.owner,
            &id(&h.env, "agent"),
            token,
            &1_000,
            &DAY,
            &true,
            &5_000, // carry 50% of unspent
            &0,
        );
    }
    // Leave the first window untouched: 500 credit banks for each token.
    h.env.ledger().set_timestamp(1_000 + DAY);

    h.client.check_and_record_batch_spend(
        &h.owner,
        &id(&h.env, "agent"),
        &vec![
            &h.env,
            AssetSpend {
                token: usdc.clone(),
                amount: 1_500,
            },
            AssetSpend {
                token: xlm.clone(),
                amount: 1_200,
            },
        ],
    );
    // usdc hit its full 1_500 capacity; xlm still has headroom.
    let ev = budget_events(&h.env, "exhausted");
    assert_eq!(ev.len(), 1);
    let (_bid, token, _spent, capacity): (String, Option<Address>, i128, i128) =
        ev[0].into_val(&h.env);
    assert_eq!(token, Some(usdc.clone()));
    assert_eq!(capacity, 1_500);

    assert_eq!(
        h.client.get_asset_budget(&id(&h.env, "agent"), &usdc).spent,
        1_500
    );
    assert_eq!(
        h.client.get_asset_budget(&id(&h.env, "agent"), &xlm).spent,
        1_200
    );

    // Beyond limit + credit the batch is still refused atomically.
    assert_eq!(
        h.client.try_check_and_record_batch_spend(
            &h.owner,
            &id(&h.env, "agent"),
            &vec![
                &h.env,
                AssetSpend {
                    token: xlm.clone(),
                    amount: 300
                },
                AssetSpend {
                    token: usdc.clone(),
                    amount: 1
                },
            ],
        ),
        Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED))
    );
    assert_eq!(
        h.client.get_asset_budget(&id(&h.env, "agent"), &xlm).spent,
        1_200
    );
}

/// Additional window boundary enforcement tests (Issue #491)
#[cfg(test)]
mod window_boundary_tests {
    use super::*;

    #[test]
    fn consume_at_exact_window_boundary_uses_new_period() {
        let h = setup();
        allocate(&h, "boundary", 1_000, Period::Daily, false);

        // Spend 500 in first period
        h.client.consume(&h.owner, &id(&h.env, "boundary"), &500);
        assert_eq!(h.client.remaining(&id(&h.env, "boundary")), 500);

        // Advance to exact boundary timestamp
        h.env.ledger().set_timestamp(1_000 + DAY);

        // Next spend should see replenished allowance (new period)
        let rem = h.client.consume(&h.owner, &id(&h.env, "boundary"), &600);
        assert_eq!(rem, 400); // 1000 - 600 = 400 remaining in new period
    }

    #[test]
    fn consume_one_second_before_boundary_uses_old_period() {
        let h = setup();
        allocate(&h, "boundary", 1_000, Period::Daily, false);

        // Spend 500 in first period
        h.client.consume(&h.owner, &id(&h.env, "boundary"), &500);
        assert_eq!(h.client.remaining(&id(&h.env, "boundary")), 500);

        // Advance to one second before boundary
        h.env.ledger().set_timestamp(1_000 + DAY - 1);

        // Spend should still be limited by old period
        let res = h
            .client
            .try_consume(&h.owner, &id(&h.env, "boundary"), &600);
        assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
    }

    #[test]
    fn rapid_consumes_across_boundary_are_tracked_separately() {
        let h = setup();
        allocate(&h, "rapid", 1_000, Period::Daily, false);

        // Spend 800 in period 1
        h.client.consume(&h.owner, &id(&h.env, "rapid"), &800);

        // Advance to period 2
        h.env.ledger().set_timestamp(1_000 + DAY);

        // Spend 800 in period 2 (should succeed, new allowance)
        h.client.consume(&h.owner, &id(&h.env, "rapid"), &800);

        // Advance to period 3
        h.env.ledger().set_timestamp(1_000 + 2 * DAY);

        // Spend 800 in period 3 (should succeed, new allowance)
        h.client.consume(&h.owner, &id(&h.env, "rapid"), &800);

        // Total spent across all periods: 2400, but each period tracked separately
        let b = h.client.get(&id(&h.env, "rapid"));
        assert_eq!(b.spent, 800); // Only current period's spend tracked
        assert_eq!(b.window_start, 1_000 + 2 * DAY);
    }

    #[test]
    fn scheduled_budget_consume_before_start_fails_with_budget_not_active() {
        let h = setup();
        let budget_id = id(&h.env, "scheduled_consume");
        let start_at = 2_000;
        let expires_at = 10_000;

        h.client.allocate_scheduled(
            &h.owner,
            &budget_id,
            &1_000,
            &Period::None,
            &false,
            &start_at,
            &expires_at,
        );

        // Before start: should fail with BudgetNotActive
        h.env.ledger().set_timestamp(1_500);
        let res = h.client.try_consume(&h.owner, &budget_id, &100);
        assert_eq!(res, Err(Ok(BudgetError::BudgetNotActive)));

        // At start: should succeed
        h.env.ledger().set_timestamp(start_at);
        let rem = h.client.consume(&h.owner, &budget_id, &100);
        assert_eq!(rem, 900);
    }

    #[test]
    fn per_asset_consume_at_exact_window_boundary_uses_new_window() {
        let h = setup();
        allocate(&h, "asset_boundary", 10_000, Period::None, false);
        let token = Address::generate(&h.env);
        h.client.set_budget_limit_with_rollover(
            &h.owner,
            &id(&h.env, "asset_boundary"),
            &token,
            &500,
            &3_600, // 1 hour window
            &true,
            &5_000, // 50% rollover
            &0,
        );

        // Spend 300 in first window
        h.client
            .check_and_record_spend(&h.owner, &id(&h.env, "asset_boundary"), &token, &300);
        assert_eq!(
            h.client
                .asset_remaining(&id(&h.env, "asset_boundary"), &token),
            200
        );

        // Advance to exact window boundary (1 hour)
        h.env.ledger().set_timestamp(1_000 + 3_600);

        // Next spend should see replenished allowance (500 base + 100 rollover = 600)
        h.client
            .check_and_record_spend(&h.owner, &id(&h.env, "asset_boundary"), &token, &600);
        assert_eq!(
            h.client
                .asset_remaining(&id(&h.env, "asset_boundary"), &token),
            0
        );
    }

    #[test]
    fn multi_window_gap_does_not_allow_double_spending_in_same_period() {
        let h = setup();
        allocate(&h, "gap", 1_000, Period::Daily, false);

        // Spend 500 in period 1
        h.client.consume(&h.owner, &id(&h.env, "gap"), &500);

        // Jump forward 3 days (skipping periods 2 and 3)
        h.env.ledger().set_timestamp(1_000 + 3 * DAY);

        // Period 4: should have full 1000 allowance (no rollover)
        assert_eq!(h.client.remaining(&id(&h.env, "gap")), 1_000);

        // Spend full 1000 in period 4
        h.client.consume(&h.owner, &id(&h.env, "gap"), &1_000);

        // Cannot spend more in period 4
        let res = h.client.try_consume(&h.owner, &id(&h.env, "gap"), &1);
        assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
    }

    #[test]
    fn window_transition_preserves_cumulative_spending_across_periods() {
        let h = setup();
        // Budget with rollover to track cumulative spending
        allocate(&h, "cumulative", 1_000, Period::Daily, true);

        // Period 1: spend 600, leave 400 unspent
        h.client.consume(&h.owner, &id(&h.env, "cumulative"), &600);
        h.env.ledger().set_timestamp(1_000 + DAY);

        // Period 2: rollover credit = 400, capacity = 1400
        // Spend 1400 (full capacity)
        let rem = h
            .client
            .consume(&h.owner, &id(&h.env, "cumulative"), &1_400);
        assert_eq!(rem, 0);
        h.env.ledger().set_timestamp(1_000 + 2 * DAY);

        // Period 3: rollover credit = 0 (all spent), capacity = 1000
        assert_eq!(h.client.remaining(&id(&h.env, "cumulative")), 1_000);

        // Total effective spending across 3 periods: 600 + 1400 + 0 = 2000
        // But each period tracked separately in `spent`
        let b = h.client.get(&id(&h.env, "cumulative"));
        assert_eq!(b.spent, 0); // Period 3 just started
        assert_eq!(b.rollover_credit, 0);
    }

    #[test]
    fn consume_with_zero_rollover_bps_does_not_accumulate_credit() {
        let h = setup();
        allocate(&h, "zero_bps", 1_000, Period::Daily, true);
        h.client
            .set_rollover_config(&h.owner, &id(&h.env, "zero_bps"), &true, &0, &500);

        // Spend 600, leave 400 unspent
        h.client.consume(&h.owner, &id(&h.env, "zero_bps"), &600);
        h.env.ledger().set_timestamp(1_000 + DAY);

        // Rollover bps = 0, so no credit despite rollover_enabled = true
        assert_eq!(h.client.remaining(&id(&h.env, "zero_bps")), 1_000);
        let b = h.client.get(&id(&h.env, "zero_bps"));
        assert_eq!(b.rollover_credit, 0);
    }

    #[test]
    fn per_asset_window_transition_resets_spent_not_cumulative() {
        let h = setup();
        allocate(&h, "asset_reset", 10_000, Period::None, false);
        let token = Address::generate(&h.env);
        h.client.set_budget_limit_with_rollover(
            &h.owner,
            &id(&h.env, "asset_reset"),
            &token,
            &1_000,
            &DAY,
            &true,
            &5_000,
            &0,
        );

        // Window 1: spend 800
        h.client
            .check_and_record_spend(&h.owner, &id(&h.env, "asset_reset"), &token, &800);
        h.env.ledger().set_timestamp(1_000 + DAY);

        // Window 2: rollover 100 (50% of 200), capacity 1100
        // Spent should be 0 for the new window
        let ab = h
            .client
            .get_asset_budget(&id(&h.env, "asset_reset"), &token);
        assert_eq!(ab.spent, 0);
        assert_eq!(ab.rollover_credit, 100);
    }
}

// --- Issue #503: deterministic, named budget error codes ---

/// The named budget codes are wire-stable: the two aliases keep the codes
/// consumers already decode, and `InvalidTimeWindow` is the new budget-band
/// code, identical in both tables.
#[test]
fn named_budget_error_codes_are_wire_stable() {
    assert_eq!(Error::BudgetNotFound, Error::NotFound);
    assert_eq!(Error::BudgetNotFound.code(), 1);
    assert_eq!(Error::ExceededSpendLimit, Error::BudgetExceeded);
    assert_eq!(Error::ExceededSpendLimit.code(), 40);
    assert_eq!(Error::BudgetExpired.code(), 44);
    assert_eq!(Error::InvalidTimeWindow.code(), 46);
    assert_eq!(Error::InvalidTimeWindow.wire_name(), "INVALID_TIME_WINDOW");

    assert_eq!(BudgetError::BudgetNotFound.code(), 1);
    assert_eq!(BudgetError::ExceededSpendLimit.code(), 40);
    assert_eq!(BudgetError::BudgetExpired.code(), 44);
    assert_eq!(BudgetError::InvalidTimeWindow.code(), 46);
    assert_eq!(
        BudgetError::from(Error::InvalidTimeWindow),
        BudgetError::InvalidTimeWindow
    );
    assert_eq!(
        Error::from(BudgetError::InvalidTimeWindow),
        Error::InvalidTimeWindow
    );
    // Issue #463: the dedicated codes are mirrored in both tables.
    assert_eq!(Error::BUDGET_OVERFLOW.code(), 48);
    assert_eq!(Error::BUDGET_LIMIT_EXCEEDED.code(), 49);
    assert_eq!(
        BudgetError::BUDGET_OVERFLOW.code(),
        Error::BUDGET_OVERFLOW.code()
    );
    assert_eq!(
        BudgetError::BUDGET_LIMIT_EXCEEDED.code(),
        Error::BUDGET_LIMIT_EXCEEDED.code()
    );
    assert_eq!(
        BudgetError::from(Error::BUDGET_LIMIT_EXCEEDED),
        BudgetError::BUDGET_LIMIT_EXCEEDED
    );
    // The three granular codes are mirrored in both tables too.
    assert_eq!(Error::BUDGET_NOT_ACTIVE.code(), 45);
    assert_eq!(Error::BUDGET_DAILY_LIMIT_EXCEEDED.code(), 97);
    assert_eq!(Error::BUDGET_TOTAL_EXCEEDED.code(), 98);
    assert_eq!(BudgetError::BUDGET_NOT_ACTIVE.code(), 45);
    assert_eq!(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED.code(), 97);
    assert_eq!(BudgetError::BUDGET_TOTAL_EXCEEDED.code(), 98);
    assert_eq!(
        BudgetError::from(Error::BUDGET_NOT_ACTIVE),
        BudgetError::BUDGET_NOT_ACTIVE
    );
    assert_eq!(
        Error::from(BudgetError::BUDGET_NOT_ACTIVE),
        Error::BUDGET_NOT_ACTIVE
    );
    assert_eq!(
        BudgetError::from(Error::BUDGET_DAILY_LIMIT_EXCEEDED),
        BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED
    );
    assert_eq!(
        Error::from(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED),
        Error::BUDGET_DAILY_LIMIT_EXCEEDED
    );
    assert_eq!(
        BudgetError::from(Error::BUDGET_TOTAL_EXCEEDED),
        BudgetError::BUDGET_TOTAL_EXCEEDED
    );
    assert_eq!(
        Error::from(BudgetError::BUDGET_TOTAL_EXCEEDED),
        Error::BUDGET_TOTAL_EXCEEDED
    );
    // The wire names are the published form an off-chain catalogue keys on.
    assert_eq!(
        BudgetError::BUDGET_NOT_ACTIVE.wire_name(),
        "BUDGET_NOT_ACTIVE"
    );
    assert_eq!(
        BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED.wire_name(),
        "BUDGET_DAILY_LIMIT_EXCEEDED"
    );
    assert_eq!(
        BudgetError::BUDGET_TOTAL_EXCEEDED.wire_name(),
        "BUDGET_TOTAL_EXCEEDED"
    );
}

/// Issue #776: the new named constants are wire-identical to the codes
/// the window guards already published, in both error tables.
#[test]
fn budget_window_error_aliases_match_existing_codes() {
    assert_eq!(Error::BudgetWindowExpired, Error::BudgetExpired);
    assert_eq!(Error::BudgetWindowExpired.code(), 44);
    assert_eq!(Error::BudgetWindowNotStarted, Error::BudgetNotActive);
    assert_eq!(Error::BudgetWindowNotStarted.code(), 45);

    assert_eq!(BudgetError::BudgetWindowExpired, BudgetError::BudgetExpired);
    assert_eq!(BudgetError::BudgetWindowExpired.code(), 44);
    assert_eq!(
        BudgetError::BudgetWindowNotStarted,
        BudgetError::BudgetNotActive
    );
    assert_eq!(BudgetError::BudgetWindowNotStarted.code(), 45);
}

/// Issue #776: a spend attempted before the scheduled start returns
/// [`BudgetError::BudgetWindowNotStarted`] on the wire, and a spend attempted
/// after expiry returns [`BudgetError::BudgetWindowExpired`] — both exact
/// codes, not just "some error".
#[test]
fn spend_outside_the_active_window_reports_the_deterministic_window_codes() {
    let h = setup();
    let bid = id(&h.env, "windowed");
    h.client.allocate_scheduled(
        &h.owner,
        &bid,
        &1_000,
        &Period::None,
        &false,
        &2_000,
        &3_000,
    );

    h.env.ledger().set_timestamp(1_999);
    let res = h.client.try_consume(&h.owner, &bid, &1);
    assert_eq!(res, Err(Ok(BudgetError::BudgetWindowNotStarted)));
    assert_eq!(BudgetError::BudgetWindowNotStarted.code(), 45);

    h.env.ledger().set_timestamp(3_000);
    let res = h.client.try_consume(&h.owner, &bid, &1);
    assert_eq!(res, Err(Ok(BudgetError::BudgetWindowExpired)));
    assert_eq!(BudgetError::BudgetWindowExpired.code(), 44);
}

#[test]
fn overspend_on_a_recurring_window_reports_the_daily_limit_code() {
    let h = setup();
    let bid = id(&h.env, "daily-cap");
    h.client
        .allocate(&h.owner, &bid, &1_000, &Period::Daily, &false, &0);
    h.client.consume(&h.owner, &bid, &1_000);
    let res = h.client.try_consume(&h.owner, &bid, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
    // The exact published code, not just the variant identity.
    assert_eq!(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED.code(), 97);
    // Nothing moved: the window's ledger still holds the authorized spend.
    assert_eq!(h.client.get(&bid).spent, 1_000);
    // The refusal clears once the window rolls.
    h.env.ledger().set_timestamp(1_000 + DAY);
    assert_eq!(h.client.consume(&h.owner, &bid, &1_000), 0);

    // A windowed per-asset allowance reports the same window-limit code.
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &bid, &token, &50, &3_600);
    h.client.check_and_record_spend(&h.owner, &bid, &token, &50);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &bid, &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
}

#[test]
fn overspend_on_a_one_shot_envelope_reports_the_total_code() {
    let h = setup();
    let bid = id(&h.env, "total-cap");
    h.client
        .allocate(&h.owner, &bid, &1_000, &Period::None, &false, &0);
    h.client.consume(&h.owner, &bid, &1_000);
    let res = h.client.try_consume(&h.owner, &bid, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
    assert_eq!(BudgetError::BUDGET_TOTAL_EXCEEDED.code(), 98);
    assert_eq!(h.client.get(&bid).spent, 1_000);
    // No window exists to roll: the depletion does not clear with time.
    h.env.ledger().set_timestamp(1_000 + 30 * DAY);
    let res = h.client.try_consume(&h.owner, &bid, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
}

#[test]
fn spend_before_a_scheduled_start_reports_not_active() {
    let h = setup();
    let bid = id(&h.env, "pending");
    h.client.allocate_scheduled(
        &h.owner,
        &bid,
        &1_000,
        &Period::None,
        &false,
        &(1_000 + DAY),
        &0,
    );
    let res = h.client.try_consume(&h.owner, &bid, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_NOT_ACTIVE)));
    assert_eq!(BudgetError::BUDGET_NOT_ACTIVE.code(), 45);
    assert_eq!(
        BudgetError::BUDGET_NOT_ACTIVE.wire_name(),
        "BUDGET_NOT_ACTIVE"
    );
    // Distinct from a closed window: the same budget spends once it starts.
    h.env.ledger().set_timestamp(1_000 + DAY);
    assert_eq!(h.client.consume(&h.owner, &bid, &1_000), 0);
}

#[test]
fn spend_on_unknown_budget_returns_budget_not_found() {
    let h = setup();
    let res = h.client.try_consume(&h.owner, &id(&h.env, "ghost"), &10);
    assert_eq!(res, Err(Ok(BudgetError::BudgetNotFound)));
    let res = h.client.try_get(&id(&h.env, "ghost"));
    assert_eq!(res, Err(Ok(Error::BudgetNotFound)));
    let token = Address::generate(&h.env);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "ghost"), &token, &10);
    assert_eq!(res, Err(Ok(BudgetError::BudgetNotFound)));
}

#[test]
fn overspend_returns_exceeded_spend_limit_and_records_nothing() {
    let h = setup();
    let bid = id(&h.env, "ops");
    h.client
        .allocate(&h.owner, &bid, &1_000, &Period::None, &false, &0);
    h.client.consume(&h.owner, &bid, &900);
    let res = h.client.try_consume(&h.owner, &bid, &101);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
    assert_eq!(h.client.get(&bid).spent, 900);

    // A windowless per-asset limit is likewise an absolute depletion.
    let token = Address::generate(&h.env);
    h.client.set_budget_limit(&h.owner, &bid, &token, &50, &0);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &bid, &token, &51);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
}

#[test]
fn spend_after_window_closes_returns_budget_expired() {
    let h = setup();
    let bid = id(&h.env, "q4");
    h.client
        .allocate(&h.owner, &bid, &1_000, &Period::None, &false, &2_000);
    h.env.ledger().set_timestamp(2_000);
    let res = h.client.try_consume(&h.owner, &bid, &1);
    assert_eq!(res, Err(Ok(BudgetError::BudgetExpired)));
    let res = h.client.try_rollover_preview(&bid);
    assert_eq!(res, Err(Ok(Error::BudgetExpired)));
}

#[test]
fn malformed_windows_return_invalid_time_window() {
    let h = setup();
    // Expiry already in the past.
    let res = h.client.try_allocate(
        &h.owner,
        &id(&h.env, "past"),
        &1_000,
        &Period::None,
        &false,
        &500,
    );
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));
    // Expiry exactly now.
    let res = h.client.try_allocate(
        &h.owner,
        &id(&h.env, "now"),
        &1_000,
        &Period::None,
        &false,
        &1_000,
    );
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));
    // Scheduled budget that expires before it starts.
    let res = h.client.try_allocate_scheduled(
        &h.owner,
        &id(&h.env, "sched"),
        &1_000,
        &Period::None,
        &false,
        &5_000,
        &4_000,
    );
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));
    // Custom recurrence with a zero-second interval.
    let bid = id(&h.env, "custom");
    h.client
        .allocate(&h.owner, &bid, &1_000, &Period::None, &false, &0);
    let res = h
        .client
        .try_set_recurrence(&h.owner, &bid, &Period::Custom, &0, &false, &0, &0);
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));
    // None of the rejected budgets were written.
    for name in ["past", "now", "sched"] {
        assert_eq!(
            h.client.try_get(&id(&h.env, name)),
            Err(Ok(Error::BudgetNotFound))
        );
    }
}

#[test]
fn seeded_rollover_calculations_keep_their_invariants() {
    let env = Env::default();
    let mut rng = DetRng::new(0x5EED_1234_5678_9ABC);

    for _ in 0..128 {
        let limit = rng.range(0, 1_000_000);
        let credit = rng.range(0, limit / 2 + 1);
        let spent = rng.range(0, limit + credit + 1);
        let window = rng.range(1, 3_600) as u64;
        let start = rng.below(1_000_000);
        let now = start.saturating_add(rng.below(10_000));
        let rollover_enabled = rng.below(2) == 1;
        let budget = Budget {
            owner: Address::generate(&env),
            limit,
            spent,
            period: Period::Custom,
            period_seconds: window,
            window_start: start,
            rollover_enabled,
            rollover_credit: credit,
            rollover_cap: rng.range(0, limit + 1),
            rollover_max_bps: rng.range(0, 10_000),
            rollover_bps: rng.range(0, 10_000),
            allow_deficit: false,
            deficit_amount: 0,
            expires_at: 0,
            state: ResourceState::Active,
        };

        let outcome = BudgetContract::calculate_rollover(&budget, now).unwrap();
        assert_eq!(
            outcome,
            BudgetContract::calculate_rollover(&budget, now).unwrap()
        );

        if outcome.is_due {
            assert!(outcome.periods >= 1);
            assert_eq!(
                outcome.periods as i128,
                (now - start) as i128 / window as i128
            );
            if !rollover_enabled {
                assert_eq!(outcome.carry_over, 0);
            } else {
                assert!(outcome.carry_over >= 0);
            }
        } else {
            assert_eq!(outcome.periods, 0);
            assert_eq!(outcome.carry_over, credit);
        }
    }
}

#[test]
fn seeded_percentage_of_limit_matches_exact_integer_math() {
    let mut rng = DetRng::new(0xB000_1000_DEAD_BEEF);
    let bound = i128::MAX / 10_000;

    for _ in 0..128 {
        let limit = rng.range(0, bound);
        let bps = rng.range(0, 10_000);
        assert_eq!(
            BudgetContract::percentage_of_limit(limit, bps),
            Ok(limit * bps / 10_000)
        );
    }

    assert_eq!(BudgetContract::percentage_of_limit(i128::MAX, 0), Ok(0));
    assert_eq!(
        BudgetContract::percentage_of_limit(i128::MAX, 10_000),
        Ok(i128::MAX)
    );
}

// ---------------------------------------------------------------------------
// Budget window rollover and reset validation (Issue #495)
// ---------------------------------------------------------------------------

use crate::WindowStatus;
use astroid_shared::events::BudgetWindowRollover;
use soroban_sdk::TryFromVal;

/// `setup()` starts the ledger at 1_000; a daily budget allocated then has
/// its first window at `[1_000, 1_000 + DAY)`.
const T0: u64 = 1_000;

fn daily(h: &Harness, name: &str, limit: i128) -> String {
    let bid = id(&h.env, name);
    h.client
        .allocate(&h.owner, &bid, &limit, &Period::Daily, &false, &0);
    bid
}

/// Every decoded `("budget", "win_roll")` payload published so far.
fn win_roll_events(env: &Env) -> std::vec::Vec<BudgetWindowRollover> {
    let cat: Val = Symbol::new(env, "budget").into_val(env);
    let act: Val = Symbol::new(env, "win_roll").into_val(env);
    env.events()
        .all()
        .iter()
        .filter(|(_, topics, _)| topics.len() == 2 && topics.contains(cat) && topics.contains(act))
        .map(|(_, _, data)| BudgetWindowRollover::try_from_val(env, &data).unwrap())
        .collect()
}

#[test]
fn window_does_not_roll_one_second_before_the_boundary() {
    let h = setup();
    let bid = daily(&h, "w1", 1_000);
    h.client.consume(&h.owner, &bid, &600);

    h.env.ledger().set_timestamp(T0 + DAY - 1);
    let status: WindowStatus = h.client.window_status(&bid);
    assert!(!status.rolled_over);
    assert_eq!(status.window_start, T0);
    assert_eq!(status.window_end, T0 + DAY);
    assert_eq!(status.spent, 600);
    // Still the old window: 400 fits, one more unit does not.
    h.client.consume(&h.owner, &bid, &400);
    assert_eq!(
        h.client.try_consume(&h.owner, &bid, &1),
        Err(Ok(BudgetError::BudgetDailyLimitExceeded))
    );
}

#[test]
fn window_rolls_exactly_at_the_boundary_and_resets_spend() {
    let h = setup();
    let bid = daily(&h, "w2", 1_000);
    h.client.consume(&h.owner, &bid, &1_000);

    // The window end is exclusive: `T0 + DAY` already belongs to window 2.
    h.env.ledger().set_timestamp(T0 + DAY);
    assert_eq!(h.client.consume(&h.owner, &bid, &1_000), 0);
    let b = h.client.get(&bid);
    assert_eq!(b.window_start, T0 + DAY);
    assert_eq!(b.spent, 1_000);

    let rolls = win_roll_events(&h.env);
    assert_eq!(rolls.len(), 1);
    let roll = &rolls[0];
    assert_eq!(roll.budget_id, bid);
    assert_eq!(roll.periods, 1);
    assert_eq!(roll.previous_spent, 1_000);
    assert_eq!(roll.window_start, T0 + DAY);
    assert_eq!(roll.window_end, T0 + 2 * DAY);
    assert_eq!(roll.timestamp, T0 + DAY);
}

#[test]
fn multi_epoch_rollover_settles_every_window_and_keeps_the_schedule() {
    let h = setup();
    let bid = daily(&h, "w3", 1_000);
    h.client.consume(&h.owner, &bid, &300);

    // Three whole windows and a bit later, nobody touched the budget.
    h.env.ledger().set_timestamp(T0 + 3 * DAY + 10);
    let status = h.client.sync_window(&bid);
    assert!(status.rolled_over);
    assert_eq!(status.periods, 3);
    // Re-anchored to the boundary, never to "now", so windows do not drift.
    assert_eq!(status.window_start, T0 + 3 * DAY);
    assert_eq!(status.window_end, T0 + 4 * DAY);
    assert_eq!(status.spent, 0);
    assert_eq!(status.remaining, 1_000);

    let rolls = win_roll_events(&h.env);
    assert_eq!(rolls.len(), 1);
    assert_eq!(rolls[0].periods, 3);
    assert_eq!(rolls[0].previous_spent, 300);

    // A second sync inside the same window is a no-op.
    let again = h.client.sync_window(&bid);
    assert!(!again.rolled_over);
    assert_eq!(again.periods, 0);
    assert_eq!(again.window_start, T0 + 3 * DAY);
}

#[test]
fn rollover_retains_historical_budget_parameters() {
    let h = setup();
    let bid = id(&h.env, "w4");
    let expires_at = T0 + 30 * DAY;
    h.client
        .allocate(&h.owner, &bid, &5_000, &Period::Weekly, &false, &expires_at);
    h.client.consume(&h.owner, &bid, &4_000);
    let before = h.client.get(&bid);

    h.env.ledger().set_timestamp(T0 + 7 * DAY);
    h.client.sync_window(&bid);
    let after: Budget = h.client.get(&bid);
    assert_eq!(after.spent, 0);
    assert_eq!(after.window_start, T0 + 7 * DAY);
    // Everything that defines the budget is untouched.
    assert_eq!(after.limit, before.limit);
    assert_eq!(after.period, before.period);
    assert_eq!(after.period_seconds, before.period_seconds);
    assert_eq!(after.rollover_enabled, before.rollover_enabled);
    assert_eq!(after.rollover_cap, before.rollover_cap);
    assert_eq!(after.rollover_bps, before.rollover_bps);
    assert_eq!(after.allow_deficit, before.allow_deficit);
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(after.owner, before.owner);
    assert_eq!(after.state, before.state);
}

#[test]
fn early_reset_re_anchors_the_window_and_defers_the_next_rollover() {
    let h = setup();
    let bid = daily(&h, "w5", 1_000);
    h.env.ledger().set_timestamp(T0 + 50_000);
    h.client.consume(&h.owner, &bid, &900);
    // Owner resets early: counters clear and the window restarts now.
    h.client.reset(&h.owner, &bid);
    let b = h.client.get(&bid);
    assert_eq!(b.spent, 0);
    assert_eq!(b.window_start, T0 + 50_000);

    // The original boundary no longer rolls the window.
    h.env.ledger().set_timestamp(T0 + DAY);
    h.client.consume(&h.owner, &bid, &700);
    assert!(!h.client.window_status(&bid).rolled_over);
    assert_eq!(
        h.client.try_consume(&h.owner, &bid, &301),
        Err(Ok(BudgetError::BudgetDailyLimitExceeded))
    );

    // One full window after the reset, it does.
    h.env.ledger().set_timestamp(T0 + 50_000 + DAY);
    let status = h.client.sync_window(&bid);
    assert!(status.rolled_over);
    assert_eq!(status.spent, 0);
    assert_eq!(status.window_start, T0 + 50_000 + DAY);
}

#[test]
fn window_status_is_read_only() {
    let h = setup();
    let bid = daily(&h, "w6", 1_000);
    h.client.consume(&h.owner, &bid, &250);
    h.env.ledger().set_timestamp(T0 + 2 * DAY);

    let preview = h.client.window_status(&bid);
    assert!(preview.rolled_over);
    assert_eq!(preview.periods, 2);
    assert_eq!(preview.spent, 0);
    // Nothing persisted and no rollover announced.
    let stored = h.client.get(&bid);
    assert_eq!(stored.window_start, T0);
    assert_eq!(stored.spent, 250);
    assert!(win_roll_events(&h.env).is_empty());
}

#[test]
fn non_recurring_budget_never_rolls_over() {
    let h = setup();
    let bid = id(&h.env, "w7");
    h.client
        .allocate(&h.owner, &bid, &1_000, &Period::None, &false, &0);
    h.client.consume(&h.owner, &bid, &400);
    h.env.ledger().set_timestamp(T0 + 365 * DAY);
    let status = h.client.sync_window(&bid);
    assert!(!status.rolled_over);
    assert_eq!(status.window_end, 0);
    assert_eq!(status.spent, 400);
    assert_eq!(status.remaining, 600);
}

#[test]
fn custom_period_rolls_on_its_own_interval() {
    let h = setup();
    let bid = id(&h.env, "w8");
    h.client
        .allocate(&h.owner, &bid, &100, &Period::Custom, &false, &0);
    h.client
        .set_recurrence(&h.owner, &bid, &Period::Custom, &3_600, &false, &0, &0);
    h.client.consume(&h.owner, &bid, &100);
    h.env.ledger().set_timestamp(T0 + 3_599);
    assert_eq!(
        h.client.try_consume(&h.owner, &bid, &1),
        Err(Ok(BudgetError::BudgetDailyLimitExceeded))
    );
    h.env.ledger().set_timestamp(T0 + 3_600);
    assert_eq!(h.client.consume(&h.owner, &bid, &100), 0);
}

#[test]
fn sync_window_before_a_scheduled_start_changes_nothing() {
    let h = setup();
    let bid = id(&h.env, "w9");
    let start = T0 + 10 * DAY;
    h.client
        .allocate_scheduled(&h.owner, &bid, &1_000, &Period::Daily, &false, &start, &0);
    let status = h.client.sync_window(&bid);
    assert!(!status.rolled_over);
    assert_eq!(status.window_start, start);
    assert_eq!(status.window_end, start + DAY);
}

#[test]
fn sync_window_reports_lifecycle_errors() {
    let h = setup();
    assert_eq!(
        h.client.try_sync_window(&id(&h.env, "nope")),
        Err(Ok(Error::NotFound))
    );

    let archived = daily(&h, "w10", 1_000);
    h.client.archive(&h.owner, &archived);
    assert_eq!(
        h.client.try_sync_window(&archived),
        Err(Ok(Error::BudgetArchived))
    );

    let expiring = id(&h.env, "w11");
    h.client.allocate(
        &h.owner,
        &expiring,
        &1_000,
        &Period::Daily,
        &false,
        &(T0 + DAY),
    );
    h.env.ledger().set_timestamp(T0 + DAY);
    assert_eq!(
        h.client.try_sync_window(&expiring),
        Err(Ok(Error::BudgetExpired))
    );
}

#[test]
fn unrepresentable_window_end_is_rejected_without_panicking() {
    let h = setup();
    let bid = id(&h.env, "w12");
    // A scheduled start so late that `start + DAY` overflows `u64`.
    let start = u64::MAX - 10;
    h.client
        .allocate_scheduled(&h.owner, &bid, &1_000, &Period::Daily, &false, &start, &0);
    assert_eq!(
        h.client.try_window_status(&bid),
        Err(Ok(Error::InvalidTimeWindow))
    );
    h.env.ledger().set_timestamp(u64::MAX - 5);
    assert_eq!(
        h.client.try_sync_window(&bid),
        Err(Ok(Error::InvalidTimeWindow))
    );
    assert_eq!(
        h.client.try_consume(&h.owner, &bid, &1),
        Err(Ok(BudgetError::InvalidTimeWindow))
    );
}

#[test]
fn rollover_with_carry_resets_spend_and_banks_credit() {
    let h = setup();
    let bid = id(&h.env, "w13");
    h.client
        .allocate(&h.owner, &bid, &1_000, &Period::Daily, &true, &0);
    h.client.consume(&h.owner, &bid, &400);
    h.env.ledger().set_timestamp(T0 + DAY);
    let status = h.client.sync_window(&bid);
    assert!(status.rolled_over);
    assert_eq!(status.spent, 0);
    // 600 unspent carried into the new window.
    assert_eq!(status.remaining, 1_600);
    assert_eq!(h.client.get(&bid).rollover_credit, 600);
}

// ---------------------------------------------------------------------------
// Issue #447: bounded rollover catch-up with a dedicated deterministic error.
// ---------------------------------------------------------------------------

#[test]
fn rollover_refuses_an_unbounded_number_of_elapsed_periods() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    let beyond = 1_000 + (crate::MAX_ROLLOVER_PERIODS as u64 + 1) * WEEK;
    h.env.ledger().set_timestamp(beyond);

    // Both the preview and the write path report the same named code — a
    // preview cannot claim a rollover the write path would refuse.
    assert_eq!(
        h.client.try_rollover_preview(&id(&h.env, "eng")),
        Err(Ok(Error::BUDGET_ROLLOVER_EXCEEDED))
    );
    assert_eq!(
        h.client.try_rollover(&h.owner, &id(&h.env, "eng")),
        Err(Ok(Error::BUDGET_ROLLOVER_EXCEEDED))
    );

    // Nothing was settled: the whole invocation reverted atomically.
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 0);
    assert_eq!(b.rollover_credit, 0);
    assert_eq!(b.window_start, 1_000);
}

#[test]
fn rollover_at_the_bounded_number_of_periods_is_allowed() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, false);
    let at_bound = 1_000 + crate::MAX_ROLLOVER_PERIODS as u64 * WEEK;
    h.env.ledger().set_timestamp(at_bound);

    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 0);
    assert_eq!(b.window_start, at_bound);
}

#[test]
fn budget_rollover_exceeded_is_wire_stable_from_the_budget_contract() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);
    h.env
        .ledger()
        .set_timestamp(1_000 + (crate::MAX_ROLLOVER_PERIODS as u64 + 1) * WEEK);
    let result = h.client.try_rollover(&h.owner, &id(&h.env, "eng"));
    let code = match result {
        Err(Ok(e)) => e.code(),
        other => panic!("expected a contract error, got {other:?}"),
    };
    assert_eq!(code, Error::BUDGET_ROLLOVER_EXCEEDED.code());
    assert_eq!(code, BudgetError::BUDGET_ROLLOVER_EXCEEDED.code());
}

// ---------------------------------------------------------------------------
// COMPREHENSIVE EDGE-CASE TESTS FOR SPENDING LIMITS
// (Issue #653: financial safety and boundary conditions)
// ---------------------------------------------------------------------------

#[test]
fn consume_exactly_at_limit_boundary() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    // Consume exactly the limit
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);
    assert_eq!(rem, 0);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 1_000);
    assert_eq!(b.limit, 1_000);
    // Any further consume fails
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
}

#[test]
fn consume_one_past_limit_fails() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &999);
    // Try to consume 2 when only 1 remains
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &2);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
    // Exactly 1 more is allowed
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(rem, 0);
}

#[test]
fn consume_with_maximum_i128_limit() {
    let h = setup();
    let max_safe = i128::MAX / 2;
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &max_safe,
        &Period::None,
        &false,
        &0,
    );
    let rem = h
        .client
        .consume(&h.owner, &id(&h.env, "eng"), &(max_safe / 2));
    assert_eq!(rem, max_safe - max_safe / 2);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, max_safe / 2);
}

#[test]
fn consume_overflow_on_sum_rejected() {
    let h = setup();
    // Allocate a large limit that leaves room for detection
    let limit = i128::MAX - 100;
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &limit,
        &Period::None,
        &false,
        &0,
    );
    // Spend most of it
    h.client
        .consume(&h.owner, &id(&h.env, "eng"), &(limit - 50));
    // Try to spend 100; remaining is 50, so this exceeds the limit
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &100);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
}

#[test]
fn multiple_consumes_accumulate_correctly() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    let rem1 = h.client.consume(&h.owner, &id(&h.env, "eng"), &100);
    assert_eq!(rem1, 900);
    let rem2 = h.client.consume(&h.owner, &id(&h.env, "eng"), &250);
    assert_eq!(rem2, 650);
    let rem3 = h.client.consume(&h.owner, &id(&h.env, "eng"), &650);
    assert_eq!(rem3, 0);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 1_000);
}

#[test]
fn window_rollover_resets_spent_to_zero() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Daily,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);
    let b1: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b1.spent, 1_000);
    assert_eq!(b1.window_start, 1_000);

    // Advance exactly one day
    h.env.ledger().set_timestamp(1_000 + DAY);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let b2: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b2.spent, 0, "spent should reset at window boundary");
    assert_eq!(b2.window_start, 1_000 + DAY, "window_start should advance");
}

#[test]
fn window_rollover_just_before_boundary_does_not_reset() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Daily,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);

    // Advance to one second before the boundary
    h.env.ledger().set_timestamp(1_000 + DAY - 1);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 1_000, "spent should not reset before boundary");
    assert_eq!(b.window_start, 1_000, "window_start should not change");
}

#[test]
fn window_rollover_just_after_boundary_still_resets() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Daily,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);

    // Advance to one second after the boundary
    h.env.ledger().set_timestamp(1_000 + DAY + 1);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 0, "spent should still be reset");
    assert_eq!(b.window_start, 1_000 + DAY);
}

#[test]
fn rollover_with_maximum_accumulated_credit() {
    let h = setup();
    let max_safe = i128::MAX / 10;
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &max_safe,
        &Period::Weekly,
        &true,
        &0,
    );
    // Don't spend anything; full allocation rolls over
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 2 * max_safe);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, max_safe);
}

#[test]
fn rollover_cap_prevents_unlimited_accumulation() {
    let h = setup();
    // Weekly budget with rollover capped at 500
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &0,
    );
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "eng"),
        &Period::Weekly,
        &0,
        &true,
        &500, // rollover_cap
        &0,   // rollover_max_bps
    );

    // Let five weeks pass untouched
    h.env.ledger().set_timestamp(1_000 + 5 * WEEK);
    // Without cap: 1000 + 1000 + 1000 + 1000 + 1000 = 5000
    // With cap at 500: 1000 + 500 = 1500
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_500);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 500);
}

#[test]
fn monthly_period_window_boundaries() {
    let h = setup();
    let start_month = 1_000u64;
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &2_000,
        &Period::Monthly,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &2_000);

    // One month later
    let next_month = start_month + astroid_shared::constants::SECONDS_PER_MONTH;
    h.env.ledger().set_timestamp(next_month);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 2_000);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 0);
}

#[test]
fn custom_period_respects_interval() {
    let h = setup();
    allocate(&h, "agent", 1_000, Period::None, false);
    // Set a custom 2-hour window
    h.client.set_recurrence(
        &h.owner,
        &id(&h.env, "agent"),
        &Period::Custom,
        &7_200, // 2 hours in seconds
        &false,
        &0,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "agent"), &1_000);

    // 1 hour 59 minutes later: not yet reset
    h.env.ledger().set_timestamp(1_000 + 7_199);
    assert_eq!(h.client.remaining(&id(&h.env, "agent")), 0);

    // Exactly 2 hours later: reset
    h.env.ledger().set_timestamp(1_000 + 7_200);
    assert_eq!(h.client.remaining(&id(&h.env, "agent")), 1_000);
}

#[test]
fn expired_budget_at_exact_expiry_timestamp() {
    let h = setup();
    let expiry = 10_000u64;
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &expiry,
    );
    // At one second before expiry, spending works
    h.env.ledger().set_timestamp(expiry - 1);
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &100);
    assert_eq!(rem, 900);

    // At exact expiry timestamp, consumption is rejected
    h.env.ledger().set_timestamp(expiry);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BudgetExpired)));

    // After expiry, still rejected
    h.env.ledger().set_timestamp(expiry + 1);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BudgetExpired)));
}

#[test]
fn set_limit_at_exact_spent_boundary() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &750);

    // Setting limit to exactly spent amount is allowed
    h.client.set_limit(&h.owner, &id(&h.env, "eng"), &750);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.limit, 750);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);

    // Cannot set below spent
    let res = h.client.try_set_limit(&h.owner, &id(&h.env, "eng"), &749);
    assert_eq!(res, Err(Ok(Error::InvalidInput)));
}

#[test]
fn transfer_allocation_exact_boundary() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.allocate(
        &h.owner,
        &id(&h.env, "ops"),
        &500,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &800);

    // Transfer exactly the remaining amount
    let available = 1_000 - 800;
    h.client
        .transfer_allocation(&h.owner, &id(&h.env, "eng"), &id(&h.env, "ops"), &available);

    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);
    assert_eq!(h.client.remaining(&id(&h.env, "ops")), 500 + available);

    // Cannot transfer more
    let res =
        h.client
            .try_transfer_allocation(&h.owner, &id(&h.env, "eng"), &id(&h.env, "ops"), &1);
    assert_eq!(res, Err(Ok(Error::BUDGET_TOTAL_EXCEEDED)));
}

#[test]
fn multiple_period_transitions_settle_correctly() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);

    // Skip 10 weeks without touching the budget
    h.env.ledger().set_timestamp(1_000 + 10 * WEEK);

    // Should settle all 10 periods at once
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_000 + 10_000);
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 10_000);
    assert_eq!(b.window_start, 1_000 + 10 * WEEK);
}

#[test]
fn rollover_with_partial_spend_across_periods() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Weekly, true);

    // Period 1: spend 300, 700 carries over
    h.client.consume(&h.owner, &id(&h.env, "eng"), &300);
    h.env.ledger().set_timestamp(1_000 + WEEK);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_700);

    // Period 2: spend 1500
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_500);
    h.env.ledger().set_timestamp(1_000 + 2 * WEEK);
    // After period 2 ends with 200 unspent, it carries over to period 3
    // Period 3 starts with 1000 + 200 = 1200 capacity
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_200);

    // Period 3: starts with 200 rollover credit
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 200);
    assert_eq!(b.spent, 0);
}

#[test]
fn frozen_then_unfrozen_budget_still_tracks_spent() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &300);
    h.client.freeze(&h.owner, &id(&h.env, "eng"));
    let b_frozen: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b_frozen.spent, 300);

    h.client.unfreeze(&h.owner, &id(&h.env, "eng"));
    let b_unfrozen: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b_unfrozen.spent, 300);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 700);
}

#[test]
fn reset_clears_exactly_spent_counter() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &5_000,
        &Period::None,
        &false,
        &0,
    );
    h.client.consume(&h.owner, &id(&h.env, "eng"), &4_750);
    h.client.reset(&h.owner, &id(&h.env, "eng"));

    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 0);
    assert_eq!(b.limit, 5_000);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 5_000);
}

#[test]
fn consume_with_zero_remaining_after_exact_spend() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    // This is the exact boundary case
    let rem = h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);
    assert_eq!(rem, 0);
    // Verify the internal state matches
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.spent, 1_000);
    assert_eq!(b.limit, 1_000);
}

#[test]
fn monthly_period_with_multiple_rollovers() {
    let h = setup();
    let month_secs = astroid_shared::constants::SECONDS_PER_MONTH;
    allocate(&h, "eng", 3_000, Period::Monthly, true);

    // Month 1: spend 1000
    h.client.consume(&h.owner, &id(&h.env, "eng"), &1_000);
    h.env.ledger().set_timestamp(1_000 + month_secs);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 5_000); // 3000 + 2000 rollover

    // Month 2: spend all 5000
    h.client.consume(&h.owner, &id(&h.env, "eng"), &5_000);
    h.env.ledger().set_timestamp(1_000 + 2 * month_secs);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 3_000); // back to base

    // Month 3: untouched
    h.env.ledger().set_timestamp(1_000 + 3 * month_secs);
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 6_000); // 3000 + 3000 rollover
}

#[test]
fn schedule_budget_start_time_enforced() {
    let h = setup();
    h.client.allocate_scheduled(
        &h.owner,
        &id(&h.env, "future"),
        &1_000,
        &Period::None,
        &false,
        &5_000, // start_at
        &0,     // expires_at
    );
    // Before start_at, budget exists but cannot be spent from
    h.env.ledger().set_timestamp(4_999);
    let res = h.client.try_consume(&h.owner, &id(&h.env, "future"), &100);
    assert!(res.is_err());

    // At start_at, spending begins
    h.env.ledger().set_timestamp(5_000);
    let rem = h.client.consume(&h.owner, &id(&h.env, "future"), &100);
    assert_eq!(rem, 900);
}

#[test]
fn schedule_budget_expired_before_start_rejected() {
    let h = setup();
    // Attempt: start_at 5000, expires_at 4999 (expires before start)
    let res = h.client.try_allocate_scheduled(
        &h.owner,
        &id(&h.env, "bad"),
        &1_000,
        &Period::None,
        &false,
        &5_000,
        &4_999,
    );
    assert_eq!(res, Err(Ok(Error::InvalidTimeWindow)));
}

#[test]
fn rollover_percentage_bps_calculation() {
    let h = setup();
    // Allocate with 50% rollover (5000 bps = 50%)
    h.client.allocate_with_rollover(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::Weekly,
        &true,
        &5_000,
        &0, // no absolute cap
        &0, // expires_at
    );

    h.client.consume(&h.owner, &id(&h.env, "eng"), &600);
    h.env.ledger().set_timestamp(1_000 + WEEK);
    // Unspent is 400; 50% of 400 = 200
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 1_200); // 1000 + 200
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.rollover_credit, 200);
}

#[test]
fn zero_budget_allocation_rejected() {
    let h = setup();
    let res = h
        .client
        .try_allocate(&h.owner, &id(&h.env, "eng"), &0, &Period::None, &false, &0);
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));
}

#[test]
fn negative_budget_allocation_rejected() {
    let h = setup();
    let res = h
        .client
        .try_allocate(&h.owner, &id(&h.env, "eng"), &-1, &Period::None, &false, &0);
    assert_eq!(res, Err(Ok(Error::InvalidAmount)));
}

// ---------------------------------------------------------------------------
// Budget Limit Adjustment Event Tests (Issue #656)
// ---------------------------------------------------------------------------

#[test]
fn set_limit_emits_budget_limit_adjusted_event() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    // Clear any previous events from allocate
    h.env.events().all();

    // Increase the limit and verify the event
    h.client.set_limit(&h.owner, &id(&h.env, "eng"), &2_000);

    let events = h.env.events().all();
    // Should have BudgetLimitAdjusted event with old_limit=1000, new_limit=2000
    let budget_limit_adjusted_found = events.iter().any(|(_, topics, data)| {
        let topic_symbol = topics.get_unchecked(0);
        if let Ok(sym) = Symbol::try_from_val(&h.env, &topic_symbol) {
            if sym == Symbol::new(&h.env, "BudgetLimitAdjusted") {
                // Verify the event was emitted with correct data
                let (budget_id, old_limit, new_limit, _authorizer): (String, i128, i128, Address) =
                    data.clone().into_val(&h.env);
                return budget_id == id(&h.env, "eng") && old_limit == 1_000 && new_limit == 2_000;
            }
        }
        false
    });
    assert!(
        budget_limit_adjusted_found,
        "BudgetLimitAdjusted event not found or incorrect"
    );

    // Verify the budget was actually updated
    let b: Budget = h.client.get(&id(&h.env, "eng"));
    assert_eq!(b.limit, 2_000);
}

#[test]
fn set_limit_captures_old_and_new_limits() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "marketing"),
        &5_000,
        &Period::None,
        &false,
        &0,
    );

    // Set multiple times to test capture of old limit
    h.client
        .set_limit(&h.owner, &id(&h.env, "marketing"), &7_500);
    h.client
        .set_limit(&h.owner, &id(&h.env, "marketing"), &10_000);

    let events = h.env.events().all();
    let limit_adjustments: std::vec::Vec<_> = events
        .iter()
        .filter_map(|(_, topics, data)| {
            let topic_symbol = topics.get_unchecked(0);
            if let Ok(sym) = Symbol::try_from_val(&h.env, &topic_symbol) {
                if sym == Symbol::new(&h.env, "BudgetLimitAdjusted") {
                    let (budget_id, old_limit, new_limit, _authorizer): (
                        String,
                        i128,
                        i128,
                        Address,
                    ) = data.clone().into_val(&h.env);
                    return Some((budget_id, old_limit, new_limit));
                }
            }
            None
        })
        .collect();

    // Verify we have at least 2 limit adjustments (from the two set_limit calls)
    assert!(limit_adjustments.len() >= 2);
}

#[test]
fn fund_emits_budget_limit_adjusted_event() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );

    // Clear any previous events
    h.env.events().all();

    // Fund (top up) the budget
    let new_limit = h.client.fund(&h.owner, &id(&h.env, "eng"), &500);
    assert_eq!(new_limit, 1_500);

    let events = h.env.events().all();
    // Should have BudgetLimitAdjusted event with old_limit=1000, new_limit=1500
    let budget_limit_adjusted_found = events.iter().any(|(_, topics, data)| {
        let topic_symbol = topics.get_unchecked(0);
        if let Ok(sym) = Symbol::try_from_val(&h.env, &topic_symbol) {
            if sym == Symbol::new(&h.env, "BudgetLimitAdjusted") {
                let (budget_id, old_limit, new_limit, _authorizer): (String, i128, i128, Address) =
                    data.clone().into_val(&h.env);
                return budget_id == id(&h.env, "eng") && old_limit == 1_000 && new_limit == 1_500;
            }
        }
        false
    });
    assert!(
        budget_limit_adjusted_found,
        "BudgetLimitAdjusted event not found for fund operation"
    );
}

#[test]
fn set_limit_event_contains_authorizer() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );

    h.env.events().all(); // Clear events
    h.client.set_limit(&h.owner, &id(&h.env, "eng"), &2_000);

    let events = h.env.events().all();
    let authorizer_found = events.iter().any(|(_, topics, data)| {
        let topic_symbol = topics.get_unchecked(0);
        if let Ok(sym) = Symbol::try_from_val(&h.env, &topic_symbol) {
            if sym == Symbol::new(&h.env, "BudgetLimitAdjusted") {
                let (_budget_id, _old_limit, _new_limit, authorizer): (
                    String,
                    i128,
                    i128,
                    Address,
                ) = data.clone().into_val(&h.env);
                return authorizer == h.owner;
            }
        }
        false
    });
    assert!(
        authorizer_found,
        "Event should contain the authorizer (owner) address"
    );
}

#[test]
fn set_limit_event_captures_exact_values() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "marketing"),
        &12_345,
        &Period::None,
        &false,
        &0,
    );

    h.env.events().all(); // Clear events
    h.client
        .set_limit(&h.owner, &id(&h.env, "marketing"), &98_765);

    let events = h.env.events().all();
    let values_match = events.iter().any(|(_, topics, data)| {
        let topic_symbol = topics.get_unchecked(0);
        if let Ok(sym) = Symbol::try_from_val(&h.env, &topic_symbol) {
            if sym == Symbol::new(&h.env, "BudgetLimitAdjusted") {
                let (_budget_id, old_limit, new_limit, _authorizer): (String, i128, i128, Address) =
                    data.clone().into_val(&h.env);
                return old_limit == 12_345 && new_limit == 98_765;
            }
        }
        false
    });
    assert!(
        values_match,
        "Event should capture exact old and new limit values"
    );
}

// Tests restored after #699 removed them.

#[test]
fn verify_budgets_batch_empty_all_pass_and_partial_failure_590() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "compute"),
        &1_000,
        &Period::Daily,
        &false,
        &0,
    );
    h.client.allocate(
        &h.owner,
        &id(&h.env, "api"),
        &500,
        &Period::Daily,
        &false,
        &0,
    );

    // Empty batch succeeds cleanly.
    let empty_res = h.client.verify_budgets_batch(&Vec::new(&h.env));
    assert!(empty_res.all_passed);
    assert_eq!(empty_res.error_code, 0);

    // Multi-budget batch where every line is within limit passes.
    let mut pass_reqs = Vec::new(&h.env);
    pass_reqs.push_back(BudgetCheckRequest {
        budget_id: id(&h.env, "compute"),
        amount: 400,
    });
    pass_reqs.push_back(BudgetCheckRequest {
        budget_id: id(&h.env, "api"),
        amount: 500,
    });
    let pass_res = h.client.verify_budgets_batch(&pass_reqs);
    assert!(pass_res.all_passed);
    assert_eq!(pass_res.error_code, 0);

    // Partial failure reports exact index, budget_id, and deterministic error code.
    let mut fail_reqs = Vec::new(&h.env);
    fail_reqs.push_back(BudgetCheckRequest {
        budget_id: id(&h.env, "compute"),
        amount: 400,
    });
    fail_reqs.push_back(BudgetCheckRequest {
        budget_id: id(&h.env, "api"),
        amount: 600,
    });
    let fail_res = h.client.verify_budgets_batch(&fail_reqs);
    assert!(!fail_res.all_passed);
    assert_eq!(fail_res.failed_index, 1);
    assert_eq!(fail_res.failed_budget_id, id(&h.env, "api"));
    assert_eq!(fail_res.error_code, Error::BudgetExceeded.code());

    // Cumulative lines against the same budget cannot exceed limit.
    let mut dup_reqs = Vec::new(&h.env);
    dup_reqs.push_back(BudgetCheckRequest {
        budget_id: id(&h.env, "api"),
        amount: 300,
    });
    dup_reqs.push_back(BudgetCheckRequest {
        budget_id: id(&h.env, "api"),
        amount: 300,
    });
    let dup_res = h.client.verify_budgets_batch(&dup_reqs);
    assert!(!dup_res.all_passed);
    assert_eq!(dup_res.failed_index, 1);
    assert_eq!(dup_res.error_code, Error::BudgetExceeded.code());
}

#[test]
fn check_period_rollover_before_during_and_after_expiry_591() {
    let h = setup();
    let start_at = 2_000u64;
    let expires_at = start_at + 2 * DAY;

    h.env.ledger().set_timestamp(1_000);
    h.client.allocate_scheduled(
        &h.owner,
        &id(&h.env, "ops"),
        &1_000,
        &Period::Daily,
        &false,
        &start_at,
        &expires_at,
    );

    // 1. Before period start: rejected as BudgetNotActive.
    assert_eq!(
        h.client.try_check_period_rollover(&id(&h.env, "ops")),
        Err(Ok(Error::BudgetNotActive))
    );

    // 2. During first active period: no rollover, spent reflects consumption.
    h.env.ledger().set_timestamp(start_at + 100);
    h.client.consume(&h.owner, &id(&h.env, "ops"), &400);
    let mid = h.client.check_period_rollover(&id(&h.env, "ops"));
    assert!(!mid.rolled_over);
    assert_eq!(mid.periods, 0);
    assert_eq!(mid.spent, 400);
    assert_eq!(mid.remaining, 600);

    // 3. Past first period end (before hard expiry): deterministic rollover resets spent.
    h.env.ledger().set_timestamp(start_at + DAY + 10);
    let rolled = h.client.check_period_rollover(&id(&h.env, "ops"));
    assert!(rolled.rolled_over);
    assert_eq!(rolled.periods, 1);
    assert_eq!(rolled.spent, 0);
    assert_eq!(rolled.remaining, 1_000);

    // 4. Past hard expiry: rejected with BudgetExpired.
    h.env.ledger().set_timestamp(expires_at);
    assert_eq!(
        h.client.try_check_period_rollover(&id(&h.env, "ops")),
        Err(Ok(Error::BudgetExpired))
    );
}

#[test]
fn spending_past_the_limit_reports_the_shared_spending_limit_code_583() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::None, false);
    h.client.consume(&h.owner, &id(&h.env, "eng"), &900);

    let result = h.client.verify_budgets_batch(&vec![
        &h.env,
        BudgetCheckRequest {
            budget_id: id(&h.env, "eng"),
            amount: 101,
        },
    ]);
    assert!(!result.all_passed);
    assert_eq!(result.failed_index, 0);
    assert_eq!(result.error_code, Error::SpendingLimitExceeded.code());
    assert_eq!(result.error_code, 40);
}

#[test]
fn spending_from_an_expired_budget_reports_the_shared_expiry_code_583() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &2_000,
    );
    h.env.ledger().set_timestamp(2_000);

    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1);
    assert_eq!(res, Err(Ok(BudgetError::BudgetExpired)));
    assert_eq!(
        BudgetError::BudgetExpired.code(),
        Error::BudgetExpired.code()
    );

    let result = h.client.verify_budgets_batch(&vec![
        &h.env,
        BudgetCheckRequest {
            budget_id: id(&h.env, "eng"),
            amount: 1,
        },
    ]);
    assert_eq!(result.error_code, 44);
}

#[test]
fn enabling_rollover_on_a_one_shot_budget_reports_invalid_rollover_period_439() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::None, false);
    assert_eq!(
        h.client
            .try_set_rollover_config(&h.owner, &id(&h.env, "eng"), &true, &5_000, &0),
        Err(Ok(Error::InvalidRolloverPeriod))
    );
    assert_eq!(Error::InvalidRolloverPeriod.code(), 99);
    assert!(!h.client.get(&id(&h.env, "eng")).rollover_enabled);

    // Disabling rollover on a one-shot budget stays valid.
    h.client
        .set_rollover_config(&h.owner, &id(&h.env, "eng"), &false, &0, &0);
}

#[test]
fn set_recurrence_rejects_rollover_without_a_recurring_period_439() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);
    assert_eq!(
        h.client.try_set_recurrence(
            &h.owner,
            &id(&h.env, "eng"),
            &Period::None,
            &0,
            &true,
            &0,
            &0
        ),
        Err(Ok(Error::InvalidRolloverPeriod))
    );
    assert_eq!(h.client.get(&id(&h.env, "eng")).period, Period::Daily);
}

#[test]
fn asset_rollover_on_a_non_resetting_limit_reports_invalid_rollover_period_439() {
    let h = setup();
    allocate(&h, "eng", 1_000, Period::Daily, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &500, &0);
    assert_eq!(
        h.client.try_set_asset_rollover_config(
            &h.owner,
            &id(&h.env, "eng"),
            &token,
            &true,
            &5_000,
            &0
        ),
        Err(Ok(Error::InvalidRolloverPeriod))
    );

    let windowed = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &windowed, &500, &DAY);
    h.client
        .set_asset_rollover_config(&h.owner, &id(&h.env, "eng"), &windowed, &true, &5_000, &0);
}

fn utilization_warnings(env: &Env) -> std::vec::Vec<BudgetUtilizationWarning> {
    budget_events(env, "warning")
        .into_iter()
        .map(|data| data.into_val(env))
        .collect()
}

/// The warning published for the spend that left the period at `spent`, if any.
fn warning_at(env: &Env, spent: i128) -> Option<BudgetUtilizationWarning> {
    utilization_warnings(env)
        .into_iter()
        .find(|w| w.spent == spent)
}

#[test]
fn utilization_warnings_fire_once_at_each_threshold_440() {
    let h = setup();
    allocate(&h, "agent", 1_000, Period::Daily, false);
    let bid = id(&h.env, "agent");

    h.client.consume(&h.owner, &bid, &700);
    assert_eq!(warning_at(&h.env, 700), None);

    h.client.consume(&h.owner, &bid, &100);
    let warning = warning_at(&h.env, 800).expect("80% warning");
    assert_eq!(
        warning,
        BudgetUtilizationWarning {
            budget_id: bid.clone(),
            threshold_bps: 8_000,
            spent: 800,
            ceiling: 1_000,
            window_start: 1_000,
        }
    );

    h.client.consume(&h.owner, &bid, &100);
    assert_eq!(warning_at(&h.env, 900), None);

    h.client.consume(&h.owner, &bid, &60);
    let warning = warning_at(&h.env, 960).expect("95% warning");
    assert_eq!(warning.threshold_bps, 9_500);

    h.client.consume(&h.owner, &bid, &40);
    assert_eq!(warning_at(&h.env, 1_000), None);
}

#[test]
fn a_spend_crossing_both_thresholds_reports_only_the_highest_440() {
    let h = setup();
    allocate(&h, "agent", 1_000, Period::Daily, false);
    let bid = id(&h.env, "agent");

    h.client.consume(&h.owner, &bid, &950);
    let warnings = utilization_warnings(&h.env);
    let at_950: std::vec::Vec<_> = warnings.iter().filter(|w| w.spent == 950).collect();
    assert_eq!(at_950.len(), 1);
    assert_eq!(at_950[0].threshold_bps, 9_500);
}

#[test]
fn utilization_warnings_do_not_repeat_within_a_period_and_rearm_after_rollover_440() {
    let h = setup();
    allocate(&h, "agent", 1_000, Period::Daily, false);
    let bid = id(&h.env, "agent");

    h.client.consume(&h.owner, &bid, &850);
    assert!(warning_at(&h.env, 850).is_some());

    // A refund drops utilization below 80%; crossing it again in the same
    // period must not announce the level a second time.
    h.client.release(&h.owner, &bid, &200);
    h.client.consume(&h.owner, &bid, &210);
    assert_eq!(warning_at(&h.env, 860), None);

    // The next period starts from zero, so the level fires again.
    h.env.ledger().set_timestamp(1_000 + DAY);
    h.client.consume(&h.owner, &bid, &800);
    let warning = warning_at(&h.env, 800).expect("warning in the new period");
    assert_eq!(warning.threshold_bps, 8_000);
    assert_eq!(warning.window_start, 1_000 + DAY);
}

#[test]
fn budget_overdraft_returns_deterministic_error() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &1_000,
        &Period::None,
        &false,
        &0,
    );
    let res = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &1_500);
    assert!(res.is_err());
}

#[test]
fn budget_period_rollover_and_allocation_error_codes() {
    let h = setup();
    let bad_alloc = h.client.try_allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &0,
        &Period::Weekly,
        &false,
        &0,
    );
    assert_eq!(bad_alloc, Err(Ok(Error::InvalidAmount)));

    allocate(&h, "agent", 1_000, Period::Daily, false);
    let bid = id(&h.env, "agent");
    h.client.consume(&h.owner, &bid, &400);
    h.env.ledger().set_timestamp(1_000 + DAY);
    assert_eq!(h.client.remaining(&bid), 1_000);
}

#[test]
fn budget_overdraft_attempt_rejected_at_limit_boundary() {
    let h = setup();
    h.client.allocate(
        &h.owner,
        &id(&h.env, "eng"),
        &500,
        &Period::None,
        &false,
        &0,
    );
    let over = h.client.try_consume(&h.owner, &id(&h.env, "eng"), &501);
    assert!(over.is_err());
    // Exact remaining balance succeeds.
    assert!(h
        .client
        .try_consume(&h.owner, &id(&h.env, "eng"), &500)
        .is_ok());
    assert_eq!(h.client.remaining(&id(&h.env, "eng")), 0);
}

#[test]
fn period_rollover_helpers_resolve_durations_and_reject_malformed_custom_682() {
    assert_eq!(
        BudgetContract::resolve_period_duration(Period::None, 0),
        Ok(None)
    );
    assert_eq!(
        BudgetContract::resolve_period_duration(Period::Daily, 0),
        Ok(Some(DAY))
    );
    assert_eq!(
        BudgetContract::resolve_period_duration(Period::Weekly, 0),
        Ok(Some(WEEK))
    );
    assert_eq!(
        BudgetContract::resolve_period_duration(Period::Monthly, 0),
        Ok(Some(MONTH))
    );
    assert_eq!(
        BudgetContract::resolve_period_duration(Period::Custom, 3_600),
        Ok(Some(3_600))
    );
    assert_eq!(
        BudgetContract::resolve_period_duration(Period::Custom, 0),
        Err(Error::BUDGET_PERIOD_INVALID)
    );
    assert_eq!(
        BudgetContract::compute_period_boundary(1_000, Period::Custom, 0),
        Err(Error::BUDGET_PERIOD_INVALID)
    );
    assert_eq!(
        BudgetContract::compute_period_boundary(1_000, Period::None, 0),
        Ok(0)
    );
    assert_eq!(
        BudgetContract::compute_period_boundary(1_000, Period::Daily, 0),
        Ok(1_000 + DAY)
    );
    assert_eq!(
        Error::BUDGET_PERIOD_INVALID.code(),
        BudgetError::BUDGET_PERIOD_INVALID.code()
    );
    assert_eq!(Error::BUDGET_PERIOD_INVALID.code(), 46);
}

#[test]
fn period_rollover_validation_exact_boundary_conditions_682() {
    let start = 10_000u64;

    // Premature timestamp before window_start is rejected.
    assert_eq!(
        BudgetContract::validate_period_rollover_boundaries(start, Period::Daily, 0, start - 1),
        Err(Error::BudgetNotActive)
    );

    // At exact start (inclusive): active, no rollover due.
    let at_start =
        BudgetContract::validate_period_rollover_boundaries(start, Period::Daily, 0, start)
            .unwrap();
    assert!(!at_start.rollover_due);
    assert_eq!(at_start.periods_elapsed, 0);
    assert_eq!(at_start.current_window_start, start);
    assert_eq!(at_start.next_window_start, start);
    assert_eq!(at_start.next_window_end, start + DAY);

    // One second before boundary: still in current window.
    let before_end = BudgetContract::validate_period_rollover_boundaries(
        start,
        Period::Daily,
        0,
        start + DAY - 1,
    )
    .unwrap();
    assert!(!before_end.rollover_due);
    assert_eq!(before_end.periods_elapsed, 0);
    assert_eq!(before_end.next_window_start, start);
    assert_eq!(before_end.next_window_end, start + DAY);

    // Exact boundary (exclusive end): rollover is due for 1 period.
    let at_end =
        BudgetContract::validate_period_rollover_boundaries(start, Period::Daily, 0, start + DAY)
            .unwrap();
    assert!(at_end.rollover_due);
    assert_eq!(at_end.periods_elapsed, 1);
    assert_eq!(at_end.current_window_start, start);
    assert_eq!(at_end.next_window_start, start + DAY);
    assert_eq!(at_end.next_window_end, start + 2 * DAY);

    // One second after boundary: still 1 period elapsed, anchored to boundary (no drift).
    let after_end = BudgetContract::validate_period_rollover_boundaries(
        start,
        Period::Daily,
        0,
        start + DAY + 1,
    )
    .unwrap();
    assert!(after_end.rollover_due);
    assert_eq!(after_end.periods_elapsed, 1);
    assert_eq!(after_end.next_window_start, start + DAY);
    assert_eq!(after_end.next_window_end, start + 2 * DAY);

    // Non-recurring budget never rolls over once active.
    let one_shot = BudgetContract::validate_period_rollover_boundaries(
        start,
        Period::None,
        0,
        start + 9 * DAY,
    )
    .unwrap();
    assert!(!one_shot.rollover_due);
    assert_eq!(one_shot.periods_elapsed, 0);
    assert_eq!(one_shot.next_window_end, 0);
}

#[test]
fn period_rollover_validation_rejects_future_timestamp_overflows_682() {
    // 1. Initial window end overflows u64 (`window_start + DAY > u64::MAX`).
    let late_start = u64::MAX - 10;
    assert_eq!(
        BudgetContract::compute_period_boundary(late_start, Period::Daily, 0),
        Err(Error::BUDGET_PERIOD_INVALID)
    );
    assert_eq!(
        BudgetContract::validate_period_rollover_boundaries(
            late_start,
            Period::Daily,
            0,
            u64::MAX - 5
        ),
        Err(Error::BUDGET_PERIOD_INVALID)
    );

    // 2. Active window is representable, but rolling over into the next window
    //    pushes `next_window_end` past `u64::MAX`.
    let edge_start = u64::MAX - DAY;
    assert_eq!(
        BudgetContract::compute_period_boundary(edge_start, Period::Daily, 0),
        Ok(u64::MAX)
    );
    assert_eq!(
        BudgetContract::validate_period_rollover_boundaries(edge_start, Period::Daily, 0, u64::MAX),
        Err(Error::BUDGET_PERIOD_INVALID)
    );

    // 3. Large custom interval whose initial boundary overflows u64.
    assert_eq!(
        BudgetContract::validate_period_rollover_boundaries(
            100,
            Period::Custom,
            u64::MAX - 50,
            1_000
        ),
        Err(Error::BUDGET_PERIOD_INVALID)
    );

    // 4. Contract-level enforcement: a budget scheduled at `u64::MAX - DAY`
    //    is valid before `u64::MAX`, and fails deterministically at `u64::MAX`
    //    without corrupting stored state.
    let h = setup();
    let bid = id(&h.env, "overflow_edge");
    h.client.allocate_scheduled(
        &h.owner,
        &bid,
        &1_000,
        &Period::Daily,
        &true,
        &edge_start,
        &0,
    );

    // Valid at `edge_start` before the boundary.
    h.env.ledger().set_timestamp(edge_start);
    let ok_val = h.client.validate_period_rollover(&bid);
    assert!(!ok_val.rollover_due);
    assert_eq!(ok_val.next_window_end, u64::MAX);

    // At `u64::MAX`, rolling over would produce an unrepresentable next window end.
    h.env.ledger().set_timestamp(u64::MAX);
    assert_eq!(
        h.client.try_validate_period_rollover(&bid),
        Err(Ok(Error::BUDGET_PERIOD_INVALID))
    );
    assert_eq!(
        h.client.try_check_period_rollover(&bid),
        Err(Ok(Error::BUDGET_PERIOD_INVALID))
    );
    assert_eq!(
        h.client.try_sync_window(&bid),
        Err(Ok(Error::BUDGET_PERIOD_INVALID))
    );
    // Storage remains untouched at `edge_start`.
    assert_eq!(h.client.get(&bid).window_start, edge_start);
}

#[test]
fn period_rollover_validation_handles_multi_period_skipping_scenarios_682() {
    let start = 1_000u64;
    let custom_window = 3_600u64;

    // Multi-period skip landing mid-period (5 full periods + 123 seconds).
    let mid_skip = BudgetContract::validate_period_rollover_boundaries(
        start,
        Period::Custom,
        custom_window,
        start + 5 * custom_window + 123,
    )
    .unwrap();
    assert!(mid_skip.rollover_due);
    assert_eq!(mid_skip.periods_elapsed, 5);
    assert_eq!(mid_skip.next_window_start, start + 5 * custom_window);
    assert_eq!(mid_skip.next_window_end, start + 6 * custom_window);

    // Exact upper bound (`MAX_ROLLOVER_PERIODS`) succeeds deterministically.
    let max_p = crate::MAX_ROLLOVER_PERIODS;
    let at_max = BudgetContract::validate_period_rollover_boundaries(
        start,
        Period::Weekly,
        0,
        start + max_p * WEEK + 42,
    )
    .unwrap();
    assert!(at_max.rollover_due);
    assert_eq!(at_max.periods_elapsed, max_p);
    assert_eq!(at_max.next_window_start, start + max_p * WEEK);
    assert_eq!(at_max.next_window_end, start + (max_p + 1) * WEEK);

    // One period beyond `MAX_ROLLOVER_PERIODS` is rejected with BUDGET_ROLLOVER_EXCEEDED.
    assert_eq!(
        BudgetContract::validate_period_rollover_boundaries(
            start,
            Period::Weekly,
            0,
            start + (max_p + 1) * WEEK
        ),
        Err(Error::BUDGET_ROLLOVER_EXCEEDED)
    );

    // Far-future `u64::MAX` timestamp with normal start fails cleanly with BUDGET_ROLLOVER_EXCEEDED.
    assert_eq!(
        BudgetContract::validate_period_rollover_boundaries(start, Period::Daily, 0, u64::MAX),
        Err(Error::BUDGET_ROLLOVER_EXCEEDED)
    );

    // End-to-end contract verification: validate -> check_period_rollover -> consume.
    let h = setup();
    let bid = id(&h.env, "multi_skip");
    h.client.allocate_with_rollover(
        &h.owner,
        &bid,
        &1_000,
        &Period::Daily,
        &true,
        &5_000, // 50% rollover
        &2_000, // cap at 2_000
        &(1_000 + 20 * DAY),
    );
    h.client.consume(&h.owner, &bid, &400);

    // Skip 4 full days + 500 seconds.
    h.env.ledger().set_timestamp(1_000 + 4 * DAY + 500);
    let preview = h.client.validate_period_rollover(&bid);
    assert!(preview.rollover_due);
    assert_eq!(preview.periods_elapsed, 4);
    assert_eq!(preview.next_window_start, 1_000 + 4 * DAY);
    assert_eq!(preview.next_window_end, 1_000 + 5 * DAY);

    // Read-only validation did not mutate storage.
    assert_eq!(h.client.get(&bid).window_start, 1_000);
    assert_eq!(h.client.get(&bid).spent, 400);

    // Applying rollover settles all 4 periods deterministically:
    // Day 1 unspent = 600 -> 50% = 300; 3 idle days * 500 = 1_500 -> total 1_800 (under 2_000 cap).
    let status = h.client.check_period_rollover(&bid);
    assert!(status.rolled_over);
    assert_eq!(status.periods, 4);
    assert_eq!(status.window_start, 1_000 + 4 * DAY);
    assert_eq!(status.window_end, 1_000 + 5 * DAY);
    assert_eq!(status.spent, 0);
    assert_eq!(status.remaining, 2_800);

    // At hard expiry, validate_period_rollover rejects with BudgetExpired.
    h.env.ledger().set_timestamp(1_000 + 20 * DAY);
    assert_eq!(
        h.client.try_validate_period_rollover(&bid),
        Err(Ok(Error::BudgetExpired))
    );
}

#[test]
fn issue_644_named_rollover_and_reset_errors_are_what_the_budget_returns() {
    let h = setup();

    // Rollover cannot be enabled on a budget that never recurs.
    allocate(&h, "oneshot", 1_000, Period::None, false);
    assert_eq!(
        h.client
            .try_set_rollover_config(&h.owner, &id(&h.env, "oneshot"), &true, &5_000, &0),
        Err(Ok(Error::BudgetRolloverNotAllowed))
    );
    assert_eq!(Error::BudgetRolloverNotAllowed.code(), 99);

    // A reset outside the budget's time window is rejected.
    h.client.allocate(
        &h.owner,
        &id(&h.env, "windowed"),
        &1_000,
        &Period::None,
        &false,
        &10_000,
    );
    h.env.ledger().set_timestamp(20_000);
    assert_eq!(
        h.client.try_reset(&h.owner, &id(&h.env, "windowed")),
        Err(Ok(Error::BudgetResetBoundsExceeded))
    );
    assert_eq!(Error::BudgetResetBoundsExceeded.code(), 44);
}

// --- Issue #647: deterministic consumption-limit boundaries ---

#[test]
fn per_asset_exact_limit_then_zero_remaining_refuses_any_spend_647() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &100, &3_600);

    // Hitting the limit exactly is allowed and leaves nothing remaining.
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &100);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 0);

    // With zero remaining, even the smallest spend is refused, and the refusal
    // leaves the recorded spend untouched.
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));
    let b = h.client.get_asset_budget(&id(&h.env, "eng"), &token);
    assert_eq!(b.spent, 100);
}

#[test]
fn per_asset_window_rolls_over_exactly_at_the_boundary_647() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &100, &3_600);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &100);

    // One second before the window ends the allowance is still exhausted.
    h.env.ledger().set_timestamp(1_000 + 3_599);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 0);
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED)));

    // At the boundary the allowance is whole again.
    h.env.ledger().set_timestamp(1_000 + 3_600);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 100);
}

#[test]
fn per_asset_one_over_the_limit_is_refused_without_state_change_647() {
    let h = setup();
    allocate(&h, "eng", 10_000, Period::None, false);
    let token = Address::generate(&h.env);
    h.client
        .set_budget_limit(&h.owner, &id(&h.env, "eng"), &token, &100, &0);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &99);

    // A one-shot allowance is an absolute depletion: one unit over is refused.
    let res = h
        .client
        .try_check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &2);
    assert_eq!(res, Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED)));
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 1);
    h.client
        .check_and_record_spend(&h.owner, &id(&h.env, "eng"), &token, &1);
    assert_eq!(h.client.asset_remaining(&id(&h.env, "eng"), &token), 0);
}
