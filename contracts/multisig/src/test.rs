#![cfg(test)]
extern crate std;

use crate::{
    quorum, validate_multisig_threshold, BatchApproval, BatchCall, GovernanceChange,
    MultiSigContract, MultiSigContractClient, QuorumStatus, SignerWeight,
};
use astroid_interfaces::ProposalState;
use astroid_shared::constants::{
    GOVERNANCE_GRACE_PERIOD, MAX_BATCH_CALLS, MAX_SIGNERS, MAX_TIMELOCK_DELAY, MIN_TIMELOCK_DELAY,
    THRESHOLD_CHANGE_DELAY_LEDGERS,
};
use astroid_shared::errors::Error;
use soroban_sdk::testutils::{Address as _, AuthorizedFunction, Events, Ledger};
use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, vec, Address, Bytes, Env, IntoVal, Symbol,
    TryFromVal, Val, Vec,
};

/// Minimal stateful contract used as a batch sub-call target: it stores values
/// keyed by id and exposes a couple of always-failing functions to exercise the
/// atomic rollback and error-mapping paths.
#[contract]
pub struct BatchHelper;

#[contracttype]
#[derive(Clone)]
enum HKey {
    Value(u64),
}

#[contractimpl]
impl BatchHelper {
    pub fn store(env: Env, key: u64, value: u64) {
        env.storage().instance().set(&HKey::Value(key), &value);
    }

    pub fn get(env: Env, key: u64) -> u64 {
        env.storage().instance().get(&HKey::Value(key)).unwrap_or(0)
    }

    /// Always fails with a contract error (atomic rollback + error propagation).
    pub fn fail(_env: Env) -> Result<(), Error> {
        Err(Error::InvalidInput)
    }

    /// Always panics (maps to [`Error::BatchCallFailed`]).
    pub fn boom(_env: Env) {
        panic!("boom");
    }
}

struct Harness {
    env: Env,
    client: MultiSigContractClient<'static>,
    signers: std::vec::Vec<Address>,
}

fn sw(a: &Address, w: u32) -> SignerWeight {
    SignerWeight {
        address: a.clone(),
        weight: w,
    }
}

fn setup(weights: &[u32], threshold: u32) -> Harness {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);

    let mut signers = std::vec::Vec::new();
    let mut sv = Vec::new(&env);
    for w in weights {
        let a = Address::generate(&env);
        sv.push_back(sw(&a, *w));
        signers.push(a);
    }
    client.initialize(&sv, &threshold);
    Harness {
        env,
        client,
        signers,
    }
}

fn payload(env: &Env) -> Bytes {
    Bytes::from_array(env, &[1, 2, 3, 4])
}

#[test]
fn initialize_state() {
    let h = setup(&[1, 1, 1], 2);
    assert_eq!(h.client.get_threshold(), 2);
    assert_eq!(h.client.get_signers().len(), 3);
    assert!(h.client.is_signer(&h.signers[0]));
    assert!(!h.client.is_locked());
}

#[test]
fn bad_threshold_rejected_on_init() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);
    let mut sv = Vec::new(&env);
    // Total weight = 2, threshold 3 > total rejected.
    sv.push_back(sw(&Address::generate(&env), 1));
    sv.push_back(sw(&Address::generate(&env), 1));
    let res = client.try_initialize(&sv, &3);
    assert_eq!(res, Err(Ok(Error::ThresholdExceeded)));
}

#[test]
fn zero_weight_rejected_on_init() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);
    let mut sv = Vec::new(&env);
    sv.push_back(sw(&Address::generate(&env), 0));
    sv.push_back(sw(&Address::generate(&env), 1));
    let res = client.try_initialize(&sv, &1);
    assert_eq!(res, Err(Ok(Error::InvalidSignerWeight)));
}

#[test]
fn duplicate_signer_rejected_on_init() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);
    let a = Address::generate(&env);
    let mut sv = Vec::new(&env);
    sv.push_back(sw(&a, 1));
    sv.push_back(sw(&a, 1));
    let res = client.try_initialize(&sv, &1);
    assert_eq!(res, Err(Ok(Error::DuplicateSigner)));
}

#[test]
fn weighted_approval_met_by_single_heavy_signer() {
    // Weights 5, 1, 1 with threshold 5: proposer (weight 5) alone executes.
    let h = setup(&[5, 1, 1], 5);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    // Proposer's own weight (5) already meets threshold 5.
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn weighted_threshold_requires_combined_weight() {
    // Weights 2, 2, 1 with threshold 3.
    let h = setup(&[2, 2, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    // Proposer contributes 2; one more signer (2) -> total 4 >= 3.
    let weight = h.client.approve(&h.signers[1], &id);
    assert_eq!(weight, 4);
    h.client.execute(&h.signers[2], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn execute_below_weight_threshold_fails() {
    // Weights 2, 2, 1 with threshold 3.
    let h = setup(&[2, 2, 1], 3);
    let _id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    // Only the weight-1 signer approves -> total 3 (proposer 2 + 1) < 3? 2+1=3 == threshold.
    // Use the lightest signer only so total stays below threshold.
    let id2 = h.client.propose(
        &h.signers[2],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    // proposer weight 1; approve with weight-2 signer -> 1+2 = 3 meets threshold.
    // Instead approve with weight-2 signer only on a proposal from weight-1 signer gives 3.
    // To stay below, approve with no one: just proposer weight 1 < 3.
    let res = h.client.try_execute(&h.signers[0], &id2);
    assert_eq!(res, Err(Ok(Error::InsufficientWeight)));
}

#[test]
fn non_signer_cannot_propose_or_approve() {
    let h = setup(&[1, 1, 1], 2);
    let stranger = Address::generate(&h.env);
    let res = h
        .client
        .try_propose(&stranger, &symbol_short!("payment"), &payload(&h.env), &0);
    assert_eq!(res, Err(Ok(Error::NotASigner)));
    // Approving is gated the same way, before the proposal is even loaded.
    let res = h.client.try_approve(&stranger, &1);
    assert_eq!(res, Err(Ok(Error::NotASigner)));
}

#[test]
fn double_approval_rejected() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    // Proposer already auto-approved.
    let res = h.client.try_approve(&h.signers[0], &id);
    assert_eq!(res, Err(Ok(Error::AlreadySigned)));
}

#[test]
fn time_lock_blocks_early_execution() {
    let h = setup(&[2, 2], 4);
    h.env.ledger().set_timestamp(1_000);
    let unlock = 5_000u64;
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &unlock,
    );
    h.client.approve(&h.signers[1], &id);
    // Threshold met (4), but time lock not reached.
    let res = h.client.try_execute(&h.signers[0], &id);
    assert_eq!(res, Err(Ok(Error::TimelockNotExpired)));

    // Advance past the lock.
    h.env.ledger().set_timestamp(6_000);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn emergency_lock_blocks_actions() {
    let h = setup(&[1, 1], 2);
    h.client.set_emergency_lock(&h.signers[0], &true);
    assert!(h.client.is_locked());
    let res = h.client.try_propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(res, Err(Ok(Error::EmergencyLock)));

    // Unlock and resume.
    h.client.set_emergency_lock(&h.signers[0], &false);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    h.client.approve(&h.signers[1], &id);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

/// Move the ledger clock forward by `seconds`.
fn advance(h: &Harness, seconds: u64) {
    let now = h.env.ledger().timestamp();
    h.env.ledger().set_timestamp(now + seconds);
}

/// Assert an event with the given `(category, action)` tuple topic was emitted.
fn assert_event(env: &Env, category: Symbol, action: Symbol) {
    let want_category: Val = category.into_val(env);
    let want_action: Val = action.into_val(env);
    let found =
        env.events().all().iter().any(|(_id, topics, _data)| {
            topics.contains(want_category) && topics.contains(want_action)
        });
    assert!(found, "expected a matching event to be emitted");
}

#[test]
fn minimal_quorum_executes_with_proposer_alone() {
    // MIN_THRESHOLD is 1, so the lightest possible configuration lets the
    // proposer's weight alone satisfy the threshold.
    let h = setup(&[1, 1, 1], 1);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn unanimous_quorum_requires_every_signer() {
    // Weights 1, 1, 1 with threshold 3 == total weight: nothing short of
    // unanimous approval reaches the threshold.
    let h = setup(&[1, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 2);
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );

    // The last approval lands exactly on the threshold.
    assert_eq!(h.client.approve(&h.signers[2], &id), 3);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn quorum_boundary_is_exact_threshold_or_bust() {
    // Weights 5, 3, 2 with threshold 10 == total weight: a weighted quorum
    // that is one signer short must not slip through.
    let h = setup(&[5, 3, 2], 10);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 8);
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );
    // 5 + 3 + 2 == 10: exactly at the threshold is enough.
    assert_eq!(h.client.approve(&h.signers[2], &id), 10);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn duplicate_approval_cannot_stack_weight() {
    // Weights 1, 1, 1 with threshold 3: a double approval from the same
    // signer would fabricate the missing quorum, so the duplicate is rejected
    // and the recorded weight is left untouched.
    let h = setup(&[1, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 2);
    assert_eq!(
        h.client.try_approve(&h.signers[1], &id),
        Err(Ok(Error::AlreadySigned))
    );
    assert_eq!(h.client.get_proposal(&id).approval_weight, 2);
    // The proposer already auto-approved at proposal time, too.
    assert_eq!(
        h.client.try_approve(&h.signers[0], &id),
        Err(Ok(Error::AlreadySigned))
    );
    assert_eq!(h.client.get_proposal(&id).approval_weight, 2);
    // Still one weight short of the quorum.
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );
}

#[test]
fn weight_sum_at_u32_max_still_verifies() {
    // Weights u32::MAX - 1 and 1 sum to exactly u32::MAX with a threshold of
    // u32::MAX: the checked accumulator must land on the boundary without
    // wrapping (a wrapped sum of 0 would fail the quorum check).
    let h = setup(&[u32::MAX - 1, 1], u32::MAX);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), u32::MAX);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn zero_threshold_rejected_on_init() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);
    let mut sv = Vec::new(&env);
    sv.push_back(sw(&Address::generate(&env), 1));
    sv.push_back(sw(&Address::generate(&env), 1));
    // Below MIN_THRESHOLD: a threshold of 0 would let a proposal execute with
    // no approval weight at all, so it is refused up front.
    let res = client.try_initialize(&sv, &0);
    assert_eq!(res, Err(Ok(Error::InvalidThreshold)));
}

#[test]
fn signer_weight_sum_overflow_rejected_on_init() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);
    let mut sv = Vec::new(&env);
    // u32::MAX + 1 has no representable total weight: the checked accumulation
    // refuses the signer set instead of wrapping it down to 1.
    sv.push_back(sw(&Address::generate(&env), u32::MAX));
    sv.push_back(sw(&Address::generate(&env), 1));
    let res = client.try_initialize(&sv, &1);
    assert_eq!(res, Err(Ok(Error::Overflow)));
}

#[test]
fn max_weight_quorum_and_capacity_edge() {
    // A lone signer holding u32::MAX weight with a threshold of u32::MAX is a
    // valid (if extreme) quorum configuration.
    let h = setup(&[u32::MAX], u32::MAX);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);

    // Admitting one more signer would push the total weight past u32::MAX, so
    // the governance change is refused rather than wrapping the capacity.
    let extra = Address::generate(&h.env);
    assert_eq!(
        h.client
            .try_propose_signer_addition(&h.signers[0], &extra, &1),
        Err(Ok(Error::Overflow))
    );
}

#[test]
fn full_capacity_unanimous_quorum_and_one_signer_too_many() {
    // A signer set sitting exactly on MAX_SIGNERS with a unanimous threshold is
    // the largest quorum configuration the contract admits.
    let n = MAX_SIGNERS as usize;
    let h = setup(&std::vec![1u32; n], MAX_SIGNERS);
    assert_eq!(h.client.get_signers().len(), MAX_SIGNERS);
    assert_eq!(h.client.get_total_weight(), MAX_SIGNERS);

    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    // Every remaining signer but the last: one weight short of unanimity.
    for i in 1..n - 1 {
        h.client.approve(&h.signers[i], &id);
    }
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );
    // The last approval lands exactly on the threshold.
    h.client.approve(&h.signers[n - 1], &id);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);

    // A set already at capacity admits nobody else, on either path.
    let extra = Address::generate(&h.env);
    assert_eq!(
        h.client.try_add_signer(&h.signers[0], &extra, &1),
        Err(Ok(Error::InvalidSignerCount))
    );
    assert_eq!(
        h.client
            .try_propose_signer_addition(&h.signers[0], &extra, &1),
        Err(Ok(Error::InvalidSignerCount))
    );
    assert!(!h.client.is_signer(&extra));
    assert_eq!(h.client.get_signers().len(), MAX_SIGNERS);
}

#[test]
fn threshold_change_applies_only_after_the_timelock() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose_threshold_change(&h.signers[0], &3);

    // Parked, not applied: the live threshold is untouched.
    assert_eq!(h.client.get_threshold(), 2);
    let pending = h.client.get_pending_change(&id);
    assert_eq!(pending.proposer, h.signers[0]);
    assert_eq!(pending.change, GovernanceChange::Threshold(3));
    assert_eq!(pending.eta, pending.proposed_at + MIN_TIMELOCK_DELAY);
    assert_eq!(pending.expires_at, pending.eta + GOVERNANCE_GRACE_PERIOD);
    assert!(!pending.executed);
    assert!(!pending.cancelled);

    // One second short of the delay is still too early.
    advance(&h, MIN_TIMELOCK_DELAY - 1);
    assert_eq!(
        h.client.try_execute_threshold_change(&h.signers[1], &id),
        Err(Ok(Error::TimelockNotExpired))
    );
    assert_eq!(h.client.get_threshold(), 2);

    // Exactly at the eta the change goes through.
    advance(&h, 1);
    h.client.execute_threshold_change(&h.signers[1], &id);
    assert_eq!(h.client.get_threshold(), 3);
    assert!(h.client.get_pending_change(&id).executed);
}

#[test]
fn cancelled_change_never_executes() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose_threshold_change(&h.signers[0], &3);

    // Any signer may veto during the review window.
    h.client.cancel_threshold_change(&h.signers[1], &id);
    let pending = h.client.get_pending_change(&id);
    assert!(pending.cancelled);
    assert!(!pending.executed);

    advance(&h, MIN_TIMELOCK_DELAY);
    assert_eq!(
        h.client.try_execute_threshold_change(&h.signers[0], &id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_eq!(h.client.get_threshold(), 2);
}

#[test]
fn a_change_can_only_be_settled_once() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose_threshold_change(&h.signers[0], &3);
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[0], &id);

    assert_eq!(
        h.client.try_execute_threshold_change(&h.signers[0], &id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_eq!(
        h.client.try_cancel_threshold_change(&h.signers[0], &id),
        Err(Ok(Error::InvalidProposalState))
    );
}

#[test]
fn matured_change_expires_after_the_grace_period() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose_threshold_change(&h.signers[0], &3);
    advance(&h, MIN_TIMELOCK_DELAY + GOVERNANCE_GRACE_PERIOD);
    assert_eq!(
        h.client.try_execute_threshold_change(&h.signers[0], &id),
        Err(Ok(Error::ProposalExpired))
    );
    assert_eq!(h.client.get_threshold(), 2);
}

#[test]
fn set_threshold_stores_pending_change() {
    let h = setup(&[1, 1, 1], 2);
    h.env.ledger().set_sequence_number(100);
    h.client.set_threshold(&h.signers[0], &3);
    // Threshold is not yet changed.
    assert_eq!(h.client.get_threshold(), 2);
    let pending = h.client.get_pending_threshold();
    assert_eq!(pending.new_threshold, 3);
    assert_eq!(pending.effective_from, 100);
}

#[test]
fn set_threshold_same_value_fails() {
    let h = setup(&[1, 1, 1], 2);
    let res = h.client.try_set_threshold(&h.signers[0], &2);
    assert_eq!(res, Err(Ok(Error::InvalidThreshold)));
}

#[test]
fn set_threshold_bounds_enforced() {
    let h = setup(&[1, 1, 1], 2);
    // Threshold larger than signer count is rejected.
    let res = h.client.try_set_threshold(&h.signers[0], &4);
    assert_eq!(res, Err(Ok(Error::ThresholdExceeded)));
    // Threshold of 0 is rejected (below MIN_THRESHOLD).
    let res = h.client.try_set_threshold(&h.signers[0], &0);
    assert_eq!(res, Err(Ok(Error::InvalidThreshold)));
}

#[test]
fn finalize_threshold_before_delay_fails() {
    let h = setup(&[1, 1, 1], 2);
    h.env.ledger().set_sequence_number(100);
    h.client.set_threshold(&h.signers[0], &3);
    // Try to finalize immediately — not enough ledgers have passed.
    let res = h.client.try_finalize_threshold(&h.signers[0]);
    assert_eq!(res, Err(Ok(Error::TimelockNotExpired)));
    // Threshold unchanged.

    assert_eq!(h.client.get_threshold(), 2);
}

#[test]
fn cancellation_still_works_while_emergency_locked() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose_threshold_change(&h.signers[0], &3);
    h.client.set_emergency_lock(&h.signers[0], &true);

    // Proposing and executing are frozen, but a hostile change can still be
    // withdrawn — freezing the multisig must not trap a pending modification.
    assert_eq!(
        h.client.try_propose_threshold_change(&h.signers[0], &1),
        Err(Ok(Error::EmergencyLock))
    );
    advance(&h, MIN_TIMELOCK_DELAY);
    assert_eq!(
        h.client.try_execute_threshold_change(&h.signers[0], &id),
        Err(Ok(Error::EmergencyLock))
    );
    h.client.cancel_threshold_change(&h.signers[1], &id);
    assert!(h.client.get_pending_change(&id).cancelled);
}

#[test]
fn non_signer_cannot_touch_governance() {
    let h = setup(&[1, 1, 1], 2);
    let stranger = Address::generate(&h.env);
    let extra = Address::generate(&h.env);

    assert_eq!(
        h.client.try_propose_threshold_change(&stranger, &1),
        Err(Ok(Error::UnauthorizedModification))
    );
    assert_eq!(
        h.client.try_propose_signer_addition(&stranger, &extra, &1),
        Err(Ok(Error::UnauthorizedModification))
    );
    assert_eq!(
        h.client
            .try_propose_weight_change(&stranger, &h.signers[0], &5),
        Err(Ok(Error::UnauthorizedModification))
    );

    let id = h.client.propose_threshold_change(&h.signers[0], &3);
    assert_eq!(
        h.client.try_cancel_threshold_change(&stranger, &id),
        Err(Ok(Error::UnauthorizedModification))
    );
    advance(&h, MIN_TIMELOCK_DELAY);
    assert_eq!(
        h.client.try_execute_threshold_change(&stranger, &id),
        Err(Ok(Error::UnauthorizedModification))
    );
}

#[test]
fn threshold_bounds_enforced_at_proposal_time() {
    // Weights 1, 1, 1 total 3, threshold 2.
    let h = setup(&[1, 1, 1], 2);
    // A threshold above the total weight can never be met, so it is not parked.
    assert_eq!(
        h.client.try_propose_threshold_change(&h.signers[0], &4),
        Err(Ok(Error::ThresholdExceeded))
    );
    // Zero is below MIN_THRESHOLD.
    assert_eq!(
        h.client.try_propose_threshold_change(&h.signers[0], &0),
        Err(Ok(Error::InvalidThreshold))
    );
    assert_eq!(h.client.get_change_count(), 0);

    let id = h.client.propose_threshold_change(&h.signers[0], &3);
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[0], &id);
    assert_eq!(h.client.get_threshold(), 3);
}

#[test]
fn finalize_threshold_after_delay_succeeds() {
    let h = setup(&[1, 1, 1], 2);
    h.env.ledger().set_sequence_number(100);
    h.client.set_threshold(&h.signers[0], &3);
    // Advance past the delay.
    h.env
        .ledger()
        .set_sequence_number(100 + THRESHOLD_CHANGE_DELAY_LEDGERS);
    h.client.finalize_threshold(&h.signers[0]);
    assert_eq!(h.client.get_threshold(), 3);
}

#[test]
fn execution_revalidates_against_live_state() {
    // Weights 2, 1, 1 (total 4) with threshold 2.
    let h = setup(&[2, 1, 1], 2);
    // Removing signer[0] leaves total weight 2, which satisfies the threshold
    // that is live right now, so the proposal is accepted.
    let removal = h
        .client
        .propose_signer_removal(&h.signers[1], &h.signers[0]);
    // Concurrently, the threshold is raised to 4.
    let raise = h.client.propose_threshold_change(&h.signers[1], &4);

    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[1], &raise);
    assert_eq!(h.client.get_threshold(), 4);

    // The removal is now unsafe — it would leave the multisig unusable — and is
    // rejected on the re-validation performed just before it is applied.
    assert_eq!(
        h.client
            .try_execute_threshold_change(&h.signers[1], &removal),
        Err(Ok(Error::ThresholdExceeded))
    );
    assert!(h.client.is_signer(&h.signers[0]));
}

#[test]
fn finalize_threshold_no_pending_fails() {
    let h = setup(&[1, 1, 1], 2);
    let res = h.client.try_finalize_threshold(&h.signers[0]);
    assert_eq!(res, Err(Ok(Error::NotFound)));
}

#[test]
fn set_threshold_overwrites_pending_change() {
    let h = setup(&[1, 1, 1], 2);
    h.env.ledger().set_sequence_number(100);
    h.client.set_threshold(&h.signers[0], &3);
    // Change mind before finalization.
    h.env.ledger().set_sequence_number(150);
    h.client.set_threshold(&h.signers[0], &1);
    let pending = h.client.get_pending_threshold();
    assert_eq!(pending.new_threshold, 1);
    assert_eq!(pending.effective_from, 150);
    // Finalize the new pending change after the delay.
    h.env
        .ledger()
        .set_sequence_number(150 + THRESHOLD_CHANGE_DELAY_LEDGERS);
    h.client.finalize_threshold(&h.signers[0]);
    assert_eq!(h.client.get_threshold(), 1);
}

#[test]
fn non_signer_cannot_set_or_finalize_threshold() {
    let h = setup(&[1, 1, 1], 2);
    let stranger = Address::generate(&h.env);
    assert_eq!(
        h.client.try_set_threshold(&stranger, &3),
        Err(Ok(Error::NotASigner))
    );
    assert_eq!(
        h.client.try_finalize_threshold(&stranger),
        Err(Ok(Error::NotASigner))
    );
}

#[test]
fn non_signer_cannot_change_config() {
    let h = setup(&[1, 1, 1], 2);
    let stranger = Address::generate(&h.env);
    assert_eq!(
        h.client.try_set_threshold(&stranger, &3),
        Err(Ok(Error::NotASigner))
    );
    assert_eq!(
        h.client.try_finalize_threshold(&stranger),
        Err(Ok(Error::NotASigner))
    );
    assert_eq!(
        h.client.try_execute_threshold_change(&stranger, &1),
        Err(Ok(Error::UnauthorizedModification))
    );
}

#[test]
fn timelock_delay_is_itself_governed() {
    let h = setup(&[1, 1, 1], 2);
    assert_eq!(h.client.get_timelock_delay(), MIN_TIMELOCK_DELAY);

    // Out-of-range delays are refused up front.
    assert_eq!(
        h.client
            .try_propose_timelock_delay_change(&h.signers[0], &(MIN_TIMELOCK_DELAY - 1)),
        Err(Ok(Error::InvalidInput))
    );
    assert_eq!(
        h.client
            .try_propose_timelock_delay_change(&h.signers[0], &(MAX_TIMELOCK_DELAY + 1)),
        Err(Ok(Error::InvalidInput))
    );

    // A change raised under the old delay keeps the eta it was given...
    let early = h.client.propose_threshold_change(&h.signers[0], &3);
    let longer = 3 * MIN_TIMELOCK_DELAY;
    let delay_change = h
        .client
        .propose_timelock_delay_change(&h.signers[0], &longer);

    advance(&h, MIN_TIMELOCK_DELAY);
    h.client
        .execute_threshold_change(&h.signers[0], &delay_change);
    assert_eq!(h.client.get_timelock_delay(), longer);

    // ...so it still executes on its original schedule.
    h.client.execute_threshold_change(&h.signers[0], &early);
    assert_eq!(h.client.get_threshold(), 3);

    // New proposals pick up the longer delay.
    let later = h.client.propose_threshold_change(&h.signers[0], &2);
    let pending = h.client.get_pending_change(&later);
    assert_eq!(pending.eta, pending.proposed_at + longer);
}

#[test]
fn add_and_remove_signer_with_weight() {
    let h = setup(&[1, 1, 1], 2);
    let new_signer = Address::generate(&h.env);

    let add = h
        .client
        .propose_signer_addition(&h.signers[0], &new_signer, &3);
    assert!(!h.client.is_signer(&new_signer));
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[0], &add);

    assert!(h.client.is_signer(&new_signer));
    let stored = h.client.get_signers();
    assert!(stored
        .iter()
        .any(|s| s.address == new_signer && s.weight == 3));

    let remove = h.client.propose_signer_removal(&h.signers[0], &new_signer);
    assert!(h.client.is_signer(&new_signer));
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[0], &remove);
    assert!(!h.client.is_signer(&new_signer));
}

#[test]
fn cannot_add_signer_with_zero_weight() {
    let h = setup(&[1, 1, 1], 2);
    let extra = Address::generate(&h.env);
    let res = h
        .client
        .try_propose_signer_addition(&h.signers[0], &extra, &0);
    assert_eq!(res, Err(Ok(Error::InvalidSignerWeight)));
}

#[test]
fn cannot_add_duplicate_signer() {
    let h = setup(&[1, 1, 1], 2);
    let res = h
        .client
        .try_propose_signer_addition(&h.signers[0], &h.signers[1], &1);
    assert_eq!(res, Err(Ok(Error::DuplicateSigner)));
}

#[test]
fn update_signer_weight_and_reach_threshold() {
    // Weights 1, 1 with threshold 2.
    let h = setup(&[1, 1], 2);
    // Bump signer[0] to weight 5; must keep total >= threshold (ok).
    let id = h
        .client
        .propose_weight_change(&h.signers[1], &h.signers[0], &5);
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[1], &id);
    let stored = h.client.get_signers();
    assert!(stored
        .iter()
        .any(|s| s.address == h.signers[0] && s.weight == 5));

    // A proposal from signer[0] now meets threshold alone.
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    h.client.execute(&h.signers[1], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn cannot_drop_total_weight_below_threshold() {
    // Weights 2, 1 with threshold 3.
    let h = setup(&[2, 1], 3);
    // Removing signer[0] (weight 2) leaves 1 < 3 -> rejected.
    let res = h
        .client
        .try_propose_signer_removal(&h.signers[1], &h.signers[0]);
    assert_eq!(res, Err(Ok(Error::ThresholdExceeded)));

    // Lowering signer[0] weight to 1 would drop total to 2 < 3 -> rejected.
    let res = h
        .client
        .try_propose_weight_change(&h.signers[1], &h.signers[0], &1);
    assert_eq!(res, Err(Ok(Error::ThresholdExceeded)));

    // Zero weights are never admissible.
    let res = h
        .client
        .try_propose_weight_change(&h.signers[1], &h.signers[0], &0);
    assert_eq!(res, Err(Ok(Error::InvalidSignerWeight)));
}

#[test]
fn direct_signer_removal_rejects_threshold_exceeded() {
    // Weights 2, 1 with threshold 3: removing the large signer leaves 1 < 3.
    let h = setup(&[2, 1], 3);
    assert_eq!(
        h.client.try_remove_signer(&h.signers[1], &h.signers[0]),
        Err(Ok(Error::ThresholdExceeded))
    );
    assert!(h.client.is_signer(&h.signers[0]));
}

#[test]
fn adding_a_signer_keeps_an_exact_threshold_satisfiable() {
    let h = setup(&[1, 1], 2);
    let extra = Address::generate(&h.env);
    h.client.add_signer(&h.signers[0], &extra, &1);
    assert_eq!(h.client.get_threshold(), 2);
    assert_eq!(h.client.get_total_weight(), 3);
    assert!(h.client.is_signer(&extra));
}

#[test]
fn governance_changes_for_unknown_signers_and_ids_are_rejected() {
    let h = setup(&[1, 1, 1], 2);
    let stranger = Address::generate(&h.env);
    assert_eq!(
        h.client
            .try_propose_signer_removal(&h.signers[0], &stranger),
        Err(Ok(Error::NotASigner))
    );
    assert_eq!(
        h.client
            .try_propose_weight_change(&h.signers[0], &stranger, &2),
        Err(Ok(Error::NotASigner))
    );
    assert_eq!(
        h.client.try_execute_threshold_change(&h.signers[0], &99),
        Err(Ok(Error::NotFound))
    );
}

#[test]
fn governance_events_are_emitted() {
    let h = setup(&[1, 1, 1], 2);
    let proposed = h.client.propose_threshold_change(&h.signers[0], &3);
    assert_event(
        &h.env,
        symbol_short!("govchange"),
        symbol_short!("proposed"),
    );

    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[0], &proposed);
    assert_event(
        &h.env,
        symbol_short!("govchange"),
        symbol_short!("executed"),
    );
    // The pre-timelock effect event is still published on application.
    assert_event(&h.env, symbol_short!("threshold"), symbol_short!("changed"));

    let cancelled = h.client.propose_threshold_change(&h.signers[0], &2);
    h.client.cancel_threshold_change(&h.signers[1], &cancelled);
    assert_event(
        &h.env,
        symbol_short!("govchange"),
        symbol_short!("cancelled"),
    );
}

struct BatchHarness {
    env: Env,
    client: MultiSigContractClient<'static>,
    helper: Address,
    helper_client: BatchHelperClient<'static>,
    signers: std::vec::Vec<Address>,
}

/// Register the multisig plus a stateful helper contract and initialize with
/// `n` signers of weight 1 and the given threshold.
fn setup_batch(n: u32, threshold: u32) -> BatchHarness {
    let weights: std::vec::Vec<u32> = (0..n).map(|_| 1).collect();
    setup_batch_weighted(&weights, threshold)
}

/// As [`setup_batch`], but with an explicit voting weight per signer.
fn setup_batch_weighted(weights: &[u32], threshold: u32) -> BatchHarness {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);

    let helper = env.register_contract(None, BatchHelper);
    let helper_client = BatchHelperClient::new(&env, &helper);

    let mut signers = std::vec::Vec::new();
    let mut sv = Vec::new(&env);
    for w in weights {
        let a = Address::generate(&env);
        sv.push_back(sw(&a, *w));
        signers.push(a);
    }
    client.initialize(&sv, &threshold);
    BatchHarness {
        env,
        client,
        helper,
        helper_client,
        signers,
    }
}

/// Build a `Vec<Address>` from indices into the harness signer list.
fn approvers(env: &Env, signers: &[Address], idx: &[usize]) -> Vec<Address> {
    let mut v = Vec::new(env);
    for i in idx {
        v.push_back(signers[*i].clone());
    }
    v
}

fn store_call(env: &Env, helper: &Address, key: u64, value: u64) -> BatchCall {
    BatchCall {
        contract: helper.clone(),
        func: symbol_short!("store"),
        args: vec![env, key.into_val(env), value.into_val(env)],
    }
}

fn fail_call(env: &Env, helper: &Address) -> BatchCall {
    BatchCall {
        contract: helper.clone(),
        func: symbol_short!("fail"),
        args: Vec::new(env),
    }
}

fn boom_call(env: &Env, helper: &Address) -> BatchCall {
    BatchCall {
        contract: helper.clone(),
        func: symbol_short!("boom"),
        args: Vec::new(env),
    }
}

#[test]
fn batch_executes_all_calls_under_single_threshold_check() {
    let h = setup_batch(3, 2);
    let calls = vec![
        &h.env,
        store_call(&h.env, &h.helper, 1, 100),
        store_call(&h.env, &h.helper, 2, 200),
    ];
    // Caller (s0) plus one approver (s1) reach threshold 2.
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(h.helper_client.get(&1), 100);
    assert_eq!(h.helper_client.get(&2), 200);
    assert_eq!(h.client.get_last_batch_nonce(), 1);
}

#[test]
fn batch_below_threshold_rejected() {
    let h = setup_batch(3, 2);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];
    // Only the caller's signature (weight 1) < threshold 2.
    let res = h.client.try_execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[]),
    );
    assert_eq!(res, Err(Ok(Error::QUORUM_NOT_MET)));
    // Nothing was executed and the nonce was not consumed.
    assert_eq!(h.helper_client.get(&1), 0);
    assert_eq!(h.client.get_last_batch_nonce(), 0);
}

#[test]
fn batch_rejects_non_signer_approver() {
    let h = setup_batch(3, 2);
    let stranger = Address::generate(&h.env);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];
    let app = vec![&h.env, h.signers[1].clone(), stranger];
    let res = h.client.try_execute_batch(&h.signers[0], &1, &calls, &app);
    assert_eq!(res, Err(Ok(Error::NotASigner)));
}

#[test]
fn batch_duplicate_approvers_do_not_stack_weight() {
    let h = setup_batch(3, 2);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];
    // The caller listed as approver too must still count once: 1 < threshold 2.
    let app = vec![&h.env, h.signers[0].clone()];
    let res = h.client.try_execute_batch(&h.signers[0], &1, &calls, &app);
    assert_eq!(res, Err(Ok(Error::QUORUM_NOT_MET)));
}

#[test]
fn batch_unanimous_quorum_requires_every_signer() {
    let h = setup_batch(3, 3);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];
    // Caller plus one approver is a single signature short of a quorum of 3.
    let res = h.client.try_execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(res, Err(Ok(Error::QUORUM_NOT_MET)));
    assert_eq!(h.helper_client.get(&1), 0);

    // Caller plus every remaining signer meets the threshold exactly.
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1, 2]),
    );
    assert_eq!(h.helper_client.get(&1), 100);
}

#[test]
fn batch_nonce_replay_rejected() {
    let h = setup_batch(3, 2);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];
    let app = approvers(&h.env, &h.signers, &[1]);
    h.client.execute_batch(&h.signers[0], &1, &calls, &app);

    // Replaying the same nonce is rejected.
    let res = h.client.try_execute_batch(&h.signers[0], &1, &calls, &app);
    assert_eq!(res, Err(Ok(Error::InvalidNonce)));
    // A nonce below the initial counter is rejected too.
    let res = h.client.try_execute_batch(&h.signers[0], &0, &calls, &app);
    assert_eq!(res, Err(Ok(Error::InvalidNonce)));

    // Nonces are monotonic, not strictly sequential: gaps are allowed.
    let calls2 = vec![&h.env, store_call(&h.env, &h.helper, 2, 200)];
    h.client.execute_batch(&h.signers[0], &5, &calls2, &app);
    assert_eq!(h.client.get_last_batch_nonce(), 5);
}

#[test]
fn batch_rolls_back_all_calls_on_sub_call_failure() {
    let h = setup_batch(3, 2);
    // store(1) succeeds, then the middle call fails, then store(2) would run.
    let calls = vec![
        &h.env,
        store_call(&h.env, &h.helper, 1, 100),
        fail_call(&h.env, &h.helper),
        store_call(&h.env, &h.helper, 2, 200),
    ];
    let res = h.client.try_execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    // The callee's own contract error is surfaced...
    assert_eq!(res, Err(Ok(Error::InvalidInput)));
    // ...and no partial state was committed (atomicity).
    assert_eq!(h.helper_client.get(&1), 0);
    assert_eq!(h.helper_client.get(&2), 0);
    // The nonce was rolled back too, so the same batch can be retried.
    assert_eq!(h.client.get_last_batch_nonce(), 0);
}

#[test]
fn batch_sub_call_panic_maps_to_batch_call_failed() {
    let h = setup_batch(3, 2);
    let calls = vec![
        &h.env,
        store_call(&h.env, &h.helper, 1, 100),
        boom_call(&h.env, &h.helper),
    ];
    let res = h.client.try_execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(res, Err(Ok(Error::BatchCallFailed)));
    assert_eq!(h.helper_client.get(&1), 0);
    assert_eq!(h.client.get_last_batch_nonce(), 0);
}

#[test]
fn batch_signatures_cover_the_entire_payload() {
    let h = setup_batch(3, 2);
    let calls = vec![
        &h.env,
        store_call(&h.env, &h.helper, 1, 100),
        store_call(&h.env, &h.helper, 2, 200),
    ];
    let app = approvers(&h.env, &h.signers, &[1]);
    h.client.execute_batch(&h.signers[0], &7, &calls, &app);

    let auths = h.env.auths();
    // The caller AND every approver authorized exactly the batch payload
    // `(nonce, calls)` — the same payload the contract re-derives internally.
    let expected: Vec<Val> = vec![&h.env, 7u64.into_val(&h.env), calls.to_val()];
    for signer in [&h.signers[0], &h.signers[1]] {
        assert!(
            auths.iter().any(|(addr, inv)| {
                addr == signer
                    && inv.function
                        == AuthorizedFunction::Contract((
                            h.client.address.clone(),
                            Symbol::new(&h.env, "execute_batch"),
                            expected.clone(),
                        ))
            }),
            "signer {signer:?} did not authorize the exact batch payload"
        );
    }
}

#[test]
fn batch_rejects_empty_calls() {
    let h = setup_batch(3, 2);
    let calls = Vec::new(&h.env);
    let res = h.client.try_execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(res, Err(Ok(Error::InvalidInput)));
}

#[test]
fn batch_rejects_too_many_calls() {
    let h = setup_batch(3, 2);
    let mut calls = Vec::new(&h.env);
    for i in 0..MAX_BATCH_CALLS + 1 {
        calls.push_back(store_call(&h.env, &h.helper, i as u64, i as u64));
    }
    let res = h.client.try_execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(res, Err(Ok(Error::InvalidInput)));
}

#[test]
fn batch_requires_signer_caller() {
    let h = setup_batch(3, 2);
    let stranger = Address::generate(&h.env);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];
    let res =
        h.client
            .try_execute_batch(&stranger, &1, &calls, &approvers(&h.env, &h.signers, &[1]));
    assert_eq!(res, Err(Ok(Error::NotASigner)));
}

#[test]
fn batch_blocked_by_emergency_lock() {
    let h = setup_batch(3, 2);
    h.client.set_emergency_lock(&h.signers[0], &true);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];
    let res = h.client.try_execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(res, Err(Ok(Error::EmergencyLock)));
}

#[test]
fn batch_execution_uses_signer_weights() {
    // A single heavy signer carries the batch on its own.
    let h = setup_batch_weighted(&[5, 1, 1], 5);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[]),
    );
    assert_eq!(h.helper_client.get(&1), 100);

    // The two light signers together fall short of the same threshold.
    let res = h.client.try_execute_batch(
        &h.signers[1],
        &2,
        &calls,
        &approvers(&h.env, &h.signers, &[2]),
    );
    assert_eq!(res, Err(Ok(Error::QUORUM_NOT_MET)));
}

#[test]
fn verify_threshold_accumulates_weight_of_distinct_signers() {
    let h = setup(&[3, 2, 1], 5);
    let weight = h.client.verify_threshold(
        &h.signers[0],
        &approvers(&h.env, &h.signers, &[1]),
        &payload(&h.env),
    );
    assert_eq!(weight, 5);
}

#[test]
fn verify_threshold_returns_weight_above_threshold() {
    let h = setup(&[3, 2, 1], 5);
    let weight = h.client.verify_threshold(
        &h.signers[0],
        &approvers(&h.env, &h.signers, &[1, 2]),
        &payload(&h.env),
    );
    assert_eq!(weight, 6);
}

#[test]
fn verify_threshold_accepts_exact_u32_max_without_duplicate_weight() {
    let h = setup(&[u32::MAX], u32::MAX);
    let repeated_signer = vec![&h.env, h.signers[0].clone(), h.signers[0].clone()];

    assert_eq!(
        h.client
            .verify_threshold(&h.signers[0], &repeated_signer, &payload(&h.env)),
        u32::MAX
    );
}

#[test]
fn verify_threshold_below_threshold_is_refused() {
    let h = setup(&[3, 2, 1], 5);
    let res = h.client.try_verify_threshold(
        &h.signers[1],
        &approvers(&h.env, &h.signers, &[2]),
        &payload(&h.env),
    );
    assert_eq!(res, Err(Ok(Error::QUORUM_NOT_MET)));
}

#[test]
fn verify_threshold_counts_a_repeated_signatory_once() {
    let h = setup(&[3, 2, 1], 5);
    // s0 listed as its own signatory must not stack its weight to 6.
    let res = h.client.try_verify_threshold(
        &h.signers[0],
        &approvers(&h.env, &h.signers, &[0]),
        &payload(&h.env),
    );
    assert_eq!(res, Err(Ok(Error::QUORUM_NOT_MET)));
}

#[test]
fn verify_threshold_rejects_unregistered_signatories() {
    let h = setup(&[3, 2, 1], 5);
    let stranger = Address::generate(&h.env);
    let signatories = vec![&h.env, stranger];
    let res = h
        .client
        .try_verify_threshold(&h.signers[0], &signatories, &payload(&h.env));
    assert_eq!(res, Err(Ok(Error::NotASigner)));

    let stranger = Address::generate(&h.env);
    let res = h.client.try_verify_threshold(
        &stranger,
        &approvers(&h.env, &h.signers, &[1]),
        &payload(&h.env),
    );
    assert_eq!(res, Err(Ok(Error::NotASigner)));
}

#[test]
fn verify_threshold_is_blocked_by_the_emergency_lock() {
    let h = setup(&[3, 2, 1], 5);
    h.client.set_emergency_lock(&h.signers[0], &true);
    let res = h.client.try_verify_threshold(
        &h.signers[0],
        &approvers(&h.env, &h.signers, &[1]),
        &payload(&h.env),
    );
    assert_eq!(res, Err(Ok(Error::EmergencyLock)));
}

#[test]
fn weight_views_report_the_configured_weights() {
    let h = setup(&[3, 2, 1], 5);
    assert_eq!(h.client.get_signer_weight(&h.signers[0]), 3);
    assert_eq!(h.client.get_signer_weight(&h.signers[2]), 1);
    assert_eq!(h.client.get_signer_weight(&Address::generate(&h.env)), 0);
    assert_eq!(h.client.get_total_weight(), 6);
}

#[test]
fn quorum_met_executes_and_one_short_fails() {
    let h = setup(&[2, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    // Proposer's weight (2) alone is one short of the threshold.
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 3);
    h.client.execute(&h.signers[0], &id);
    let p = h.client.get_proposal(&id);
    assert!(p.executed);
    assert_eq!(p.approval_weight, 3);
}

#[test]
fn approval_from_removed_signer_no_longer_counts() {
    let h = setup(&[2, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 3);

    // Signer 1 leaves after approving: the remaining set can still reach the
    // threshold, but signer 1's approval must not.
    h.client.remove_signer(&h.signers[0], &h.signers[1]);
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );

    // A current signer tops it back up to quorum.
    h.client.approve(&h.signers[2], &id);
    h.client.execute(&h.signers[0], &id);
    assert_eq!(h.client.get_proposal(&id).approval_weight, 3);
}

#[test]
fn reduced_signer_weight_is_applied_at_execution() {
    let h = setup(&[1, 2, 1], 2);
    let id = h.client.propose(
        &h.signers[1],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.get_proposal(&id).approval_weight, 2);

    let change = h
        .client
        .propose_weight_change(&h.signers[0], &h.signers[1], &1);
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[0], &change);
    assert_eq!(h.client.get_signer_weight(&h.signers[1]), 1);

    assert_eq!(
        h.client.try_execute(&h.signers[1], &id),
        Err(Ok(Error::InsufficientWeight))
    );
}

#[test]
fn approval_weight_uses_current_signer_weights() {
    let h = setup(&[u32::MAX - 2, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), u32::MAX - 1);

    let change = h
        .client
        .propose_weight_change(&h.signers[1], &h.signers[0], &1);
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[1], &change);

    let newcomer = Address::generate(&h.env);
    h.client.add_signer(&h.signers[0], &newcomer, &2);
    // Historical weights would overflow u32; approvals are recomputed using
    // the current weights of the signers who actually approved.
    assert_eq!(h.client.approve(&newcomer, &id), 4);
    assert_eq!(h.client.get_proposal(&id).approval_weight, 4);
}

#[test]
fn pending_threshold_is_revalidated_on_finalize() {
    let h = setup(&[1, 1, 1], 1);
    h.env.ledger().set_sequence_number(100);
    h.client.set_threshold(&h.signers[0], &3);
    // The signer set shrinks while the change is pending (current threshold 1
    // is still satisfiable, so the removal itself is allowed).
    h.client.remove_signer(&h.signers[0], &h.signers[2]);

    h.env
        .ledger()
        .set_sequence_number(100 + THRESHOLD_CHANGE_DELAY_LEDGERS);
    assert_eq!(
        h.client.try_finalize_threshold(&h.signers[0]),
        Err(Ok(Error::ThresholdExceeded))
    );
    assert_eq!(h.client.get_threshold(), 1);
}

#[test]
fn adding_signer_that_overflows_total_weight_is_rejected() {
    let h = setup(&[u32::MAX - 1], 1);
    let newcomer = Address::generate(&h.env);
    assert_eq!(
        h.client.try_add_signer(&h.signers[0], &newcomer, &2),
        Err(Ok(Error::Overflow))
    );
    assert!(!h.client.is_signer(&newcomer));
    // Threshold checks keep working afterwards.
    assert_eq!(h.client.get_total_weight(), u32::MAX - 1);
}

#[test]
fn signer_set_with_invalid_weights_or_duplicates_is_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    let id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &id);
    let a = Address::generate(&env);
    let b = Address::generate(&env);

    assert_eq!(
        client.try_initialize(&vec![&env, sw(&a, 1), sw(&a, 1)], &1),
        Err(Ok(Error::DuplicateSigner))
    );
    assert_eq!(
        client.try_initialize(&vec![&env, sw(&a, 1), sw(&b, 0)], &1),
        Err(Ok(Error::InvalidSignerWeight))
    );
    assert_eq!(
        client.try_initialize(&vec![&env, sw(&a, u32::MAX), sw(&b, 1)], &1),
        Err(Ok(Error::Overflow))
    );
    // Nothing was stored by the rejected attempts.
    client.initialize(&vec![&env, sw(&a, 1), sw(&b, 1)], &2);
    assert_eq!(client.get_threshold(), 2);
}

#[test]
fn threshold_voting_duplicate_ballot_rejected_for_multiple_signers() {
    let h = setup(&[2, 3, 4], 7);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("action"),
        &payload(&h.env),
        &0,
    );

    // Proposer (signers[0]) weight = 2. Duplicate vote from proposer is rejected.
    assert_eq!(
        h.client.try_approve(&h.signers[0], &id),
        Err(Ok(Error::AlreadySigned))
    );

    // signers[1] (weight = 3) approves -> total weight 5 < 7
    let w1 = h.client.approve(&h.signers[1], &id);
    assert_eq!(w1, 5);

    // Duplicate vote from signers[1] is rejected
    assert_eq!(
        h.client.try_approve(&h.signers[1], &id),
        Err(Ok(Error::AlreadySigned))
    );

    // Proposal cannot execute yet because weight 5 < threshold 7
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );

    // signers[2] (weight = 4) approves -> total weight 9 >= 7
    let w2 = h.client.approve(&h.signers[2], &id);
    assert_eq!(w2, 9);

    // Duplicate vote from signers[2] is also rejected
    assert_eq!(
        h.client.try_approve(&h.signers[2], &id),
        Err(Ok(Error::AlreadySigned))
    );

    // Now proposal successfully executes and transitions state
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);

    // Cannot approve an already executed proposal
    assert_eq!(
        h.client.try_approve(&h.signers[1], &id),
        Err(Ok(Error::InvalidProposalState))
    );
}

#[test]
fn threshold_voting_exact_boundary_transitions_state() {
    // Exactly meeting threshold: 3 + 2 = 5, threshold = 5
    let h = setup(&[3, 2, 1], 5);
    let id = h
        .client
        .propose(&h.signers[0], &symbol_short!("pay"), &payload(&h.env), &0);

    // Total weight currently 3 (proposer only) < 5
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );

    // signers[1] (weight 2) approves -> total weight is exactly 5 == threshold
    let total = h.client.approve(&h.signers[1], &id);
    assert_eq!(total, 5);

    // Execution succeeds and proposal is marked executed
    h.client.execute(&h.signers[2], &id);
    let proposal = h.client.get_proposal(&id);
    assert!(proposal.executed);
    assert_eq!(proposal.approval_weight, 5);
}

#[test]
fn weight_update_timelock_creation_queuing_premature_failure_and_success() {
    let h = setup(&[2, 2], 3);
    h.env.ledger().set_timestamp(1_000);

    // 1. Propose signer weight update
    let prop_id = h
        .client
        .propose_weight_change(&h.signers[0], &h.signers[1], &5);

    // 2. Queuing state verification: verify change is queued with eta = proposed_at + MIN_TIMELOCK_DELAY
    let pending = h.client.get_pending_change(&prop_id);
    assert_eq!(pending.proposer, h.signers[0]);
    assert_eq!(
        pending.change,
        GovernanceChange::SignerWeight(h.signers[1].clone(), 5)
    );
    assert_eq!(pending.proposed_at, 1_000);
    assert_eq!(pending.eta, 1_000 + MIN_TIMELOCK_DELAY);
    assert!(!pending.executed);

    // 3. Premature execution failure: attempting to execute before timelock expires fails with TIMELOCK_NOT_EXPIRED
    advance(&h, MIN_TIMELOCK_DELAY - 1);
    let res = h
        .client
        .try_execute_threshold_change(&h.signers[0], &prop_id);
    assert_eq!(res, Err(Ok(Error::TimelockNotExpired)));

    // Verify weight remains unchanged prematurely
    let signers_before = h.client.get_signers();
    assert!(signers_before
        .iter()
        .any(|s| s.address == h.signers[1] && s.weight == 2));

    // 4. Successful post-timelock execution: advance timestamp to eta and execute successfully
    advance(&h, 1);
    h.client.execute_threshold_change(&h.signers[0], &prop_id);

    let pending_after = h.client.get_pending_change(&prop_id);
    assert!(pending_after.executed);

    let signers_after = h.client.get_signers();
    assert!(signers_after
        .iter()
        .any(|s| s.address == h.signers[1] && s.weight == 5));
}

#[test]
fn quorum_modification_proposal_enforces_timelock_delay() {
    let h = setup(&[2, 2], 3);
    h.env.ledger().set_timestamp(10_000);

    // Propose a proposal with quorum/weight action and unlock_at = 0
    let prop_id = h.client.propose(
        &h.signers[0],
        &symbol_short!("weight"),
        &payload(&h.env),
        &0,
    );

    let prop = h.client.get_proposal(&prop_id);
    assert_eq!(prop.unlock_at, 10_000 + MIN_TIMELOCK_DELAY);

    h.client.approve(&h.signers[1], &prop_id);

    // Premature execution returns TimelockNotExpired
    let res = h.client.try_execute(&h.signers[0], &prop_id);
    assert_eq!(res, Err(Ok(Error::TimelockNotExpired)));

    // Post-timelock execution succeeds
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute(&h.signers[0], &prop_id);
    assert!(h.client.get_proposal(&prop_id).executed);
}

/// How many events carry the `(category, action)` topic pair.
fn count_events(env: &Env, category: &str, action: &str) -> u32 {
    let want_category: Val = Symbol::new(env, category).into_val(env);
    let want_action: Val = Symbol::new(env, action).into_val(env);
    env.events()
        .all()
        .iter()
        .filter(|(_id, topics, _data)| {
            topics.contains(want_category) && topics.contains(want_action)
        })
        .count() as u32
}

/// The tally carried by the most recent `batch/quorum` event.
fn last_batch_quorum_status(env: &Env) -> QuorumStatus {
    let category: Val = Symbol::new(env, "batch").into_val(env);
    let action: Val = symbol_short!("quorum").into_val(env);
    let (_, _, data) = env
        .events()
        .all()
        .iter()
        .rev()
        .find(|(_, topics, _)| topics.contains(category) && topics.contains(action))
        .expect("no batch quorum event");
    let (_, status): (u64, QuorumStatus) = <(u64, QuorumStatus)>::try_from_val(env, &data).unwrap();
    status
}

#[test]
fn weight_accumulation_is_checked_and_narrowing_refuses_to_truncate() {
    // Ordinary accumulation, in the wide type it is computed in.
    assert_eq!(quorum::add_weight(0, 5), Ok(5));
    assert_eq!(quorum::add_weight(5, 3), Ok(8));
    assert_eq!(
        quorum::add_weight(u32::MAX as i128 - 1, 1),
        Ok(u32::MAX as i128)
    );

    // Narrowing: the exact boundary is fine, one past it is refused rather
    // than wrapped down into a value that could falsely fail a quorum.
    assert_eq!(quorum::narrow(0), Ok(0));
    assert_eq!(quorum::narrow(u32::MAX as i128), Ok(u32::MAX));
    assert_eq!(quorum::narrow(u32::MAX as i128 + 1), Err(Error::Overflow));
    assert_eq!(quorum::narrow(i128::MAX), Err(Error::Overflow));
    assert_eq!(quorum::narrow(-1), Err(Error::Overflow));
    assert_eq!(quorum::narrow(i128::MIN), Err(Error::Overflow));
}

#[test]
fn the_threshold_comparison_is_inclusive_and_saturating() {
    // `>=`: an exact match is met, one short is not, overshooting is fine.
    assert!(!quorum::is_met(9, 10));
    assert!(quorum::is_met(10, 10));
    assert!(quorum::is_met(u32::MAX, 10));

    // Remaining saturates at zero rather than wrapping below it.
    assert_eq!(quorum::remaining(0, 10), 10);
    assert_eq!(quorum::remaining(9, 10), 1);
    assert_eq!(quorum::remaining(10, 10), 0);
    assert_eq!(quorum::remaining(u32::MAX, 10), 0);

    // Each flow reports its own shortfall code through the one helper.
    assert_eq!(
        quorum::require(9, 10, Error::InsufficientWeight),
        Err(Error::InsufficientWeight)
    );
    assert_eq!(
        quorum::require(9, 10, Error::ThresholdNotMet),
        Err(Error::ThresholdNotMet)
    );
    assert!(quorum::require(10, 10, Error::ThresholdNotMet).is_ok());
    assert!(quorum::require(u32::MAX, 10, Error::ThresholdNotMet).is_ok());
}

#[test]
fn exact_threshold_and_exceeding_threshold_both_verify() {
    // Weights 4, 3, 3 with threshold 10 — the last two approvals together land
    // exactly on the bar, the third pushes past it, and neither is a failure.
    let h = setup(&[4, 3, 3], 10);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 7);
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );
    // 4 + 3 == 7, + 3 == 10: exactly at the threshold.
    assert_eq!(h.client.approve(&h.signers[2], &id), 10);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);

    // A second proposal that overshoots: 4 + 3 + 3 == 10 is exact, but a
    // threshold of 8 is exceeded by the first two approvals alone.
    let over = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &over), 7);
    h.client.approve(&h.signers[2], &over);
    h.client.execute(&h.signers[0], &over);
    assert!(h.client.get_proposal(&over).executed);
    // The recorded tally is the real sum, never clamped down to the threshold.
    assert_eq!(h.client.get_proposal(&over).approval_weight, 10);
}

#[test]
fn quorum_status_reports_the_verified_tally_on_both_sides_of_the_bar() {
    let short = QuorumStatus::evaluate(7, 2, 10, 12);
    assert!(short.was_short());
    assert_eq!(short.remaining, 3);
    assert_eq!(
        short.ensure_met(Error::ThresholdNotMet),
        Err(Error::ThresholdNotMet)
    );

    let exact = QuorumStatus::evaluate(10, 3, 10, 12);
    assert!(!exact.was_short());
    assert_eq!(exact.remaining, 0);
    assert!(exact.ensure_met(Error::ThresholdNotMet).is_ok());

    // Exceeding the bar is met, with nothing outstanding.
    let over = QuorumStatus::evaluate(u32::MAX, 3, 10, u32::MAX);
    assert!(!over.was_short());
    assert_eq!(over.remaining, 0);
    assert_eq!(over.total_weight, u32::MAX);
}

#[test]
fn an_approval_added_and_a_threshold_met_are_distinct_events() {
    let h = setup(&[4, 3, 3], 10);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );

    // Creation with a sub-threshold proposer: no quorum yet.
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 0);

    // One approval recorded, still short of the bar: an approval event, no
    // quorum event.
    h.client.approve(&h.signers[1], &id);
    assert_eq!(count_events(&h.env, "proposal", "approved"), 1);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 0);

    // The second approval lands exactly on the threshold: both events fire.
    h.client.approve(&h.signers[2], &id);
    assert_eq!(count_events(&h.env, "proposal", "approved"), 2);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 1);

    // Executing does not re-announce a quorum that was already reached.
    h.client.execute(&h.signers[0], &id);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 1);
    assert_eq!(count_events(&h.env, "proposal", "executed"), 1);
}

#[test]
fn the_proposers_own_weight_can_meet_the_threshold_at_creation() {
    // A single heavy signer is the whole quorum: the threshold is met the
    // moment the proposal exists, and announced exactly once, at creation.
    let h = setup(&[10, 1], 10);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.get_proposal(&id).approval_weight, 10);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 1);

    // A further approval pushes the tally past the bar without re-announcing.
    assert_eq!(h.client.approve(&h.signers[1], &id), 11);
    assert_eq!(count_events(&h.env, "proposal", "approved"), 1);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 1);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn an_unauthorized_signer_never_reaches_the_tally_or_the_quorum_event() {
    let h = setup(&[4, 3, 3], 10);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    let stranger = Address::generate(&h.env);

    // An unregistered address is refused on the signer-set lookup, before any
    // approval flag is written.
    assert_eq!(
        h.client.try_approve(&stranger, &id),
        Err(Ok(Error::NotASigner))
    );
    assert_eq!(
        h.client.try_execute(&stranger, &id),
        Err(Ok(Error::NotASigner))
    );
    // The tally is untouched and no quorum was announced.
    assert_eq!(h.client.get_proposal(&id).approval_weight, 4);
    assert_eq!(count_events(&h.env, "proposal", "approved"), 0);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 0);

    // Nor may an unregistered address propose in the first place.
    assert_eq!(
        h.client
            .try_propose(&stranger, &symbol_short!("payment"), &payload(&h.env), &0,),
        Err(Ok(Error::NotASigner))
    );
}

#[test]
fn approval_tracking_follows_the_live_signer_set() {
    // Weights 1, 2, 2, 1 with threshold 3: the proposer plus one approver land
    // exactly on the bar.
    let h = setup(&[1, 2, 2, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 3);
    assert_eq!(count_events(&h.env, "proposal", "approved"), 1);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 1);

    // Now drop that approver. The remaining total weight (4) still clears the
    // threshold, so the removal is admissible — but their approval flag is
    // still on disk while the tally is rebuilt from the live signer set, so it
    // stops counting. Approval tracking follows the current owners, not a
    // cached total.
    h.client.remove_signer(&h.signers[0], &h.signers[1]);
    assert!(!h.client.is_signer(&h.signers[1]));
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );
    assert!(!h.client.get_proposal(&id).executed);

    // A re-weighted signer is credited at its *current* weight: promoting
    // signer[2] to 3 makes its single approval carry the whole quorum.
    let reweigh = h
        .client
        .propose_weight_change(&h.signers[0], &h.signers[2], &3);
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[0], &reweigh);
    assert_eq!(h.client.get_signer_weight(&h.signers[2]), 3);

    let second = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[2], &second), 4);
    h.client.execute(&h.signers[0], &second);
    assert!(h.client.get_proposal(&second).executed);
}

#[test]
fn a_reweight_does_not_make_the_next_approval_a_false_quorum_transition() {
    // The cached tally records two approvals, but re-weighting the proposer
    // makes the *live* tally already quorate before any new approval lands.
    let h = setup(&[1, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 2);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 0);

    let reweigh = h
        .client
        .propose_weight_change(&h.signers[1], &h.signers[0], &5);
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[1], &reweigh);

    let added = Address::generate(&h.env);
    let add = h.client.propose_signer_addition(&h.signers[0], &added, &1);
    advance(&h, MIN_TIMELOCK_DELAY);
    h.client.execute_threshold_change(&h.signers[0], &add);

    // The live tally was 6 before this approval (5 + 1) and is 7 after it.
    // Both sides of the transition are met, so no quorum event is announced.
    h.client.approve(&added, &id);
    assert_eq!(h.client.get_proposal(&id).approval_weight, 7);
    assert_eq!(count_events(&h.env, "proposal", "quorum"), 0);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn a_batch_quorum_is_announced_with_its_verified_tally() {
    let h = setup_batch_weighted(&[4, 3, 3], 7);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 7)];
    // Caller (weight 4) + one approver (weight 3) == 7: exactly the threshold.
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(h.helper_client.get(&1), 7);
    assert_eq!(count_events(&h.env, "batch", "quorum"), 1);
    assert_eq!(count_events(&h.env, "batch", "executed"), 1);
}

#[test]
fn a_batch_below_the_threshold_never_announces_a_quorum() {
    let h = setup_batch_weighted(&[4, 3, 3], 8);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 2, 9)];
    // 4 + 3 == 7 is one short: refused, nothing executed, no quorum event.
    assert_eq!(
        h.client.try_execute_batch(
            &h.signers[0],
            &1,
            &calls,
            &approvers(&h.env, &h.signers, &[1])
        ),
        Err(Ok(Error::QUORUM_NOT_MET))
    );
    assert_eq!(h.helper_client.get(&2), 0);
    assert_eq!(count_events(&h.env, "batch", "quorum"), 0);
    assert_eq!(count_events(&h.env, "batch", "executed"), 0);

    // The same batch with the third signer listed reaches 10, past the bar.
    h.client.execute_batch(
        &h.signers[0],
        &2,
        &calls,
        &approvers(&h.env, &h.signers, &[1, 2]),
    );
    assert_eq!(h.helper_client.get(&2), 9);
    assert_eq!(count_events(&h.env, "batch", "quorum"), 1);
}

#[test]
fn batch_signature_weight_is_checked_and_duplicates_count_once() {
    // Weights 4, 3 with threshold 4: the caller alone reaches the bar, so a
    // repeated entry for the same key must not be able to manufacture one.
    let h = setup_batch_weighted(&[4, 3], 4);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 3, 3)];
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        // The caller listed three times over: counted once, and it clears the
        // bar on its own without help from anyone.
        &approvers(&h.env, &h.signers, &[0, 0, 0]),
    );
    assert_eq!(h.helper_client.get(&3), 3);
    assert_eq!(count_events(&h.env, "batch", "quorum"), 1);
    // The event reports one distinct signer, not the three list entries.
    assert_eq!(last_batch_quorum_status(&h.env).approvers, 1);

    // Raise the bar past what one key can reach, and the same duplication is
    // still worth nothing: the batch is short, not quorate.
    let strict = setup_batch_weighted(&[4, 3], 5);
    let calls = vec![&strict.env, store_call(&strict.env, &strict.helper, 4, 4)];
    assert_eq!(
        strict.client.try_execute_batch(
            &strict.signers[0],
            &1,
            &calls,
            &approvers(&strict.env, &strict.signers, &[0, 0, 0]),
        ),
        Err(Ok(Error::QUORUM_NOT_MET))
    );
    assert_eq!(strict.helper_client.get(&4), 0);
    assert_eq!(count_events(&strict.env, "batch", "quorum"), 0);
}

/// Threshold equal to total weight: unanimous approval required.
/// This is the maximal valid threshold configuration.
#[test]
fn threshold_equals_total_weight_requires_unanimous_approval() {
    let h = setup(&[3, 2, 1], 6); // total weight = 6, threshold = 6
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );

    // Proposer weight 3 < threshold 6
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );

    // One more signer (weight 2) -> total 5 < 6
    h.client.approve(&h.signers[1], &id);
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );

    // Last signer (weight 1) -> total 6 == threshold
    h.client.approve(&h.signers[2], &id);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

/// Threshold exceeding total weight is rejected at initialization.
#[test]
fn threshold_exceeding_total_weight_rejected_at_init() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);

    // Total weight = 5, threshold = 6 > total
    let mut sv = Vec::new(&env);
    sv.push_back(sw(&Address::generate(&env), 3));
    sv.push_back(sw(&Address::generate(&env), 2));
    let res = client.try_initialize(&sv, &6);
    assert_eq!(res, Err(Ok(Error::ThresholdExceeded)));
}

/// Threshold of zero is rejected at initialization (below MIN_THRESHOLD).
#[test]
fn threshold_zero_rejected_at_init() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);

    let mut sv = Vec::new(&env);
    sv.push_back(sw(&Address::generate(&env), 1));
    sv.push_back(sw(&Address::generate(&env), 1));
    let res = client.try_initialize(&sv, &0);
    assert_eq!(res, Err(Ok(Error::InvalidThreshold)));
}

/// Removed signer's approval no longer counts toward quorum.
/// Covered by `approval_from_removed_signer_no_longer_counts` but adding
/// an explicit batch variant for completeness.
#[test]
fn removed_signer_approval_does_not_count_in_batch() {
    let h = setup_batch_weighted(&[4, 3, 2], 6);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];

    // Caller (4) + approver (3) = 7 >= 6
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(h.helper_client.get(&1), 100);

    // Remove the approver (weight 3)
    h.client.remove_signer(&h.signers[0], &h.signers[1]);
    // Now caller (4) alone < threshold 6, need new approver
    let calls2 = vec![&h.env, store_call(&h.env, &h.helper, 2, 200)];
    assert_eq!(
        h.client.try_execute_batch(
            &h.signers[0],
            &2,
            &calls2,
            &approvers(&h.env, &h.signers, &[1]), // signer[1] no longer exists
        ),
        Err(Ok(Error::NotASigner))
    );

    // With remaining signer (weight 2) -> 4 + 2 = 6 >= threshold
    h.client.execute_batch(
        &h.signers[0],
        &3,
        &calls2,
        &approvers(&h.env, &h.signers, &[2]),
    );
    assert_eq!(h.helper_client.get(&2), 200);
}

/// Inactive (removed) signer cannot approve a proposal.
#[test]
fn inactive_signer_cannot_approve_proposal() {
    let h = setup(&[2, 2, 2], 4);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("action"),
        &payload(&h.env),
        &0,
    );

    // Remove signer[1] before they approve
    h.client.remove_signer(&h.signers[0], &h.signers[1]);

    // signer[1] tries to approve but is no longer a signer
    assert_eq!(
        h.client.try_approve(&h.signers[1], &id),
        Err(Ok(Error::NotASigner))
    );

    // signer[2] approves -> proposer(2) + signer[2](2) = 4 >= threshold
    h.client.approve(&h.signers[2], &id);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

/// Unauthorized caller (non-signer) receives NotASigner on approve.
#[test]
fn unauthorized_caller_receives_not_a_signer_on_approve() {
    let h = setup(&[1, 1, 1], 2);
    let stranger = Address::generate(&h.env);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("action"),
        &payload(&h.env),
        &0,
    );

    assert_eq!(
        h.client.try_approve(&stranger, &id),
        Err(Ok(Error::NotASigner))
    );
}

/// Unauthorized caller receives NotASigner on execute_batch.
#[test]
fn unauthorized_caller_receives_not_a_signer_on_execute_batch() {
    let h = setup_batch(3, 2);
    let stranger = Address::generate(&h.env);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];

    assert_eq!(
        h.client
            .try_execute_batch(&stranger, &1, &calls, &approvers(&h.env, &h.signers, &[1]),),
        Err(Ok(Error::NotASigner))
    );
}

/// Emergency lock blocks batch execution even with valid signatures.
#[test]
fn emergency_lock_blocks_batch_execution() {
    let h = setup_batch(3, 2);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];

    h.client.set_emergency_lock(&h.signers[0], &true);
    assert_eq!(
        h.client.try_execute_batch(
            &h.signers[0],
            &1,
            &calls,
            &approvers(&h.env, &h.signers, &[1]),
        ),
        Err(Ok(Error::EmergencyLock))
    );

    h.client.set_emergency_lock(&h.signers[0], &false);
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(h.helper_client.get(&1), 100);
}

/// Duplicate signers in approvers list are counted once (batch).
#[test]
fn duplicate_signers_in_batch_approvers_count_once() {
    let h = setup_batch_weighted(&[4, 3], 4);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];

    // Caller listed multiple times in approvers - must count once
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[0, 0, 0]),
    );
    assert_eq!(h.helper_client.get(&1), 100);
    assert_eq!(count_events(&h.env, "batch", "quorum"), 1);
}

/// Batch with caller + approvers exceeding threshold still succeeds.
#[test]
fn batch_weight_exceeding_threshold_succeeds() {
    let h = setup_batch_weighted(&[4, 3, 2], 5);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];

    // Caller (4) + two approvers (3 + 2) = 9 > threshold 5
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1, 2]),
    );
    assert_eq!(h.helper_client.get(&1), 100);
    assert_eq!(count_events(&h.env, "batch", "quorum"), 1);
}

/// verify_threshold with duplicate signatories counts weight once.
#[test]
fn verify_threshold_duplicate_signatories_count_once() {
    let h = setup(&[3, 2], 4);
    let payload = payload(&h.env);

    // caller (3) + same signer listed twice in signatories
    let signatories = vec![&h.env, h.signers[0].clone(), h.signers[0].clone()];
    let res = h
        .client
        .try_verify_threshold(&h.signers[0], &signatories, &payload);
    assert_eq!(res, Err(Ok(Error::QUORUM_NOT_MET))); // 3 < 4

    // caller (3) + distinct signer (2) = 5 >= 4
    let signatories2 = vec![&h.env, h.signers[1].clone()];
    let weight = h
        .client
        .verify_threshold(&h.signers[0], &signatories2, &payload);
    assert_eq!(weight, 5);
}

/// Proposal approval with weight exactly at threshold boundary.
#[test]
fn proposal_approval_exact_threshold_boundary() {
    // Weights: 3, 2, 1. Threshold = 5.
    // Proposer (3) + signer[1] (2) = 5 exactly.
    let h = setup(&[3, 2, 1], 5);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("action"),
        &payload(&h.env),
        &0,
    );

    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );

    let w = h.client.approve(&h.signers[1], &id);
    assert_eq!(w, 5);

    h.client.execute(&h.signers[2], &id);
    assert!(h.client.get_proposal(&id).executed);
}

/// Batch execution with weight exactly at threshold boundary.
#[test]
fn batch_execution_exact_threshold_boundary() {
    let h = setup_batch_weighted(&[3, 2, 1], 5);
    let calls = vec![&h.env, store_call(&h.env, &h.helper, 1, 100)];

    // Caller (3) + signer[1] (2) = 5 exactly
    h.client.execute_batch(
        &h.signers[0],
        &1,
        &calls,
        &approvers(&h.env, &h.signers, &[1]),
    );
    assert_eq!(h.helper_client.get(&1), 100);
    assert_eq!(count_events(&h.env, "batch", "quorum"), 1);
}

/// Removed signer cannot be re-added with same address without new weight validation.
#[test]
fn removed_signer_can_be_readded_with_valid_weight() {
    let h = setup(&[2, 2], 3);
    let new_signer = Address::generate(&h.env);

    // Add signer
    h.client.add_signer(&h.signers[0], &new_signer, &2);
    assert!(h.client.is_signer(&new_signer));

    // Remove signer
    h.client.remove_signer(&h.signers[0], &new_signer);
    assert!(!h.client.is_signer(&new_signer));

    // Re-add with different weight
    h.client.add_signer(&h.signers[0], &new_signer, &3);
    assert!(h.client.is_signer(&new_signer));
    assert_eq!(h.client.get_signer_weight(&new_signer), 3);
}

fn ba(signer: &Address, proposal_id: u64) -> BatchApproval {
    BatchApproval {
        signer: signer.clone(),
        proposal_id,
    }
}

fn new_proposal(h: &Harness, proposer: usize) -> u64 {
    h.client.propose(
        &h.signers[proposer],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    )
}

#[test]
fn batch_confirms_several_proposals_in_one_call() {
    // Weights 1,1,1,1 threshold 3: each proposal needs two more approvals.
    let h = setup(&[1, 1, 1, 1], 3);
    let p1 = new_proposal(&h, 0);
    let p2 = new_proposal(&h, 0);
    let p3 = new_proposal(&h, 0);

    let batch = vec![
        &h.env,
        ba(&h.signers[1], p1),
        ba(&h.signers[2], p1),
        ba(&h.signers[1], p2),
        ba(&h.signers[2], p2),
        ba(&h.signers[1], p3),
    ];
    let weights = h.client.approve_batch(&batch);
    // Final per-proposal weight, reported for every entry in batch order.
    assert_eq!(weights, vec![&h.env, 3u32, 3, 3, 3, 2]);
    assert_eq!(h.client.get_proposal(&p1).approval_weight, 3);
    assert_eq!(h.client.get_proposal(&p2).approval_weight, 3);
    assert_eq!(h.client.get_proposal(&p3).approval_weight, 2);

    // Threshold successes are executable; the partial one is not.
    h.client.execute(&h.signers[0], &p1);
    h.client.execute(&h.signers[0], &p2);
    assert_eq!(
        h.client.try_execute(&h.signers[0], &p3),
        Err(Ok(Error::InsufficientWeight))
    );
}

#[test]
fn partial_batch_accumulates_with_later_single_approvals() {
    let h = setup(&[2, 1, 1], 4);
    let p = new_proposal(&h, 1); // weight 1
    let weights = h.client.approve_batch(&vec![&h.env, ba(&h.signers[2], p)]);
    assert_eq!(weights, vec![&h.env, 2u32]);
    assert_eq!(
        h.client.try_execute(&h.signers[0], &p),
        Err(Ok(Error::InsufficientWeight))
    );
    assert_eq!(h.client.approve(&h.signers[0], &p), 4);
    h.client.execute(&h.signers[0], &p);
}

#[test]
fn weighted_batch_meets_threshold() {
    let h = setup(&[5, 3, 2], 8);
    let p = new_proposal(&h, 2); // weight 2
    let weights = h
        .client
        .approve_batch(&vec![&h.env, ba(&h.signers[0], p), ba(&h.signers[1], p)]);
    assert_eq!(weights, vec![&h.env, 10u32, 10]);
    h.client.execute(&h.signers[2], &p);
    assert!(h.client.get_proposal(&p).executed);
}

#[test]
fn batch_with_an_invalid_signer_records_nothing() {
    let h = setup(&[1, 1, 1], 2);
    let p1 = new_proposal(&h, 0);
    let p2 = new_proposal(&h, 0);
    let outsider = Address::generate(&h.env);
    let res = h
        .client
        .try_approve_batch(&vec![&h.env, ba(&h.signers[1], p1), ba(&outsider, p2)]);
    assert_eq!(res, Err(Ok(Error::NotASigner)));
    // The valid first entry was rolled back with the rest of the batch.
    assert_eq!(h.client.get_proposal(&p1).approval_weight, 1);
    assert_eq!(h.client.approve(&h.signers[1], &p1), 2);
}

#[test]
fn removed_signer_is_not_an_active_batch_signer() {
    let h = setup(&[1, 1, 1], 2);
    let p = new_proposal(&h, 0);
    h.client.remove_signer(&h.signers[0], &h.signers[2]);
    assert_eq!(
        h.client
            .try_approve_batch(&vec![&h.env, ba(&h.signers[2], p)]),
        Err(Ok(Error::NotASigner))
    );
}

#[test]
fn duplicate_signature_in_one_batch_is_refused() {
    let h = setup(&[1, 1, 1], 3);
    let p = new_proposal(&h, 0);
    let res = h
        .client
        .try_approve_batch(&vec![&h.env, ba(&h.signers[1], p), ba(&h.signers[1], p)]);
    assert_eq!(res, Err(Ok(Error::DuplicateSigner)));
    assert_eq!(h.client.get_proposal(&p).approval_weight, 1);
}

#[test]
fn batch_cannot_resign_an_existing_approval() {
    let h = setup(&[1, 1, 1], 3);
    let p = new_proposal(&h, 0);
    // The proposer's approval is already on-chain.
    assert_eq!(
        h.client
            .try_approve_batch(&vec![&h.env, ba(&h.signers[0], p)]),
        Err(Ok(Error::AlreadySigned))
    );
}

#[test]
fn batch_rejects_unknown_executed_empty_and_oversized_inputs() {
    let h = setup(&[3, 1, 1], 3);
    let done = new_proposal(&h, 0);
    h.client.execute(&h.signers[0], &done);
    assert_eq!(
        h.client
            .try_approve_batch(&vec![&h.env, ba(&h.signers[1], done)]),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_eq!(
        h.client
            .try_approve_batch(&vec![&h.env, ba(&h.signers[1], 999)]),
        Err(Ok(Error::NotFound))
    );
    assert_eq!(
        h.client.try_approve_batch(&Vec::new(&h.env)),
        Err(Ok(Error::InvalidInput))
    );
    let mut big = Vec::new(&h.env);
    for i in 0..(MAX_BATCH_CALLS as u64 + 1) {
        big.push_back(ba(&h.signers[1], i + 100));
    }
    assert_eq!(
        h.client.try_approve_batch(&big),
        Err(Ok(Error::InvalidInput))
    );
}

#[test]
fn batch_is_refused_under_emergency_lock() {
    let h = setup(&[1, 1, 1], 2);
    let p = new_proposal(&h, 0);
    h.client.set_emergency_lock(&h.signers[0], &true);
    assert_eq!(
        h.client
            .try_approve_batch(&vec![&h.env, ba(&h.signers[1], p)]),
        Err(Ok(Error::EmergencyLock))
    );
}

#[test]
fn every_distinct_batch_signer_authorizes_the_call() {
    let h = setup(&[1, 1, 1, 1], 4);
    let p1 = new_proposal(&h, 0);
    let p2 = new_proposal(&h, 0);
    let batch = vec![
        &h.env,
        ba(&h.signers[1], p1),
        ba(&h.signers[2], p1),
        ba(&h.signers[1], p2),
    ];
    h.client.approve_batch(&batch);
    let auths = h.env.auths();
    for signer in [&h.signers[1], &h.signers[2]] {
        let n = auths
            .iter()
            .filter(|(addr, inv)| {
                addr == signer
                    && matches!(
                        &inv.function,
                        AuthorizedFunction::Contract((c, f, _))
                            if *c == h.client.address && *f == Symbol::new(&h.env, "approve_batch")
                    )
            })
            .count();
        assert_eq!(n, 1, "each distinct signer authorizes exactly once");
    }
    // A signer not in the batch was never asked to authorize.
    assert!(!auths.iter().any(|(addr, _)| *addr == h.signers[3]));
}

#[test]
fn batch_emits_a_concise_summary_event() {
    let h = setup(&[1, 1, 1], 2);
    let p1 = new_proposal(&h, 0);
    let p2 = new_proposal(&h, 0);
    h.client
        .approve_batch(&vec![&h.env, ba(&h.signers[1], p1), ba(&h.signers[1], p2)]);
    let topic: Vec<Val> = (
        Symbol::new(&h.env, "proposal"),
        Symbol::new(&h.env, "batch_apr"),
    )
        .into_val(&h.env);
    let summaries: std::vec::Vec<(u32, Vec<u64>, u64)> = h
        .env
        .events()
        .all()
        .iter()
        .filter(|(id, topics, _)| *id == h.client.address && *topics == topic)
        .map(|(_, _, data)| <(u32, Vec<u64>, u64)>::try_from_val(&h.env, &data).unwrap())
        .collect();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].0, 2);
    assert_eq!(summaries[0].1, vec![&h.env, p1, p2]);
}

#[test]
fn verify_weight_covers_insufficient_exact_and_excess_totals() {
    let env = Env::default();
    let a = Address::generate(&env);
    let b = Address::generate(&env);
    let c = Address::generate(&env);
    let signers = vec![&env, sw(&a, 4), sw(&b, 3), sw(&c, 3)];
    let all = |_s: &SignerWeight| true;
    let without_c = |s: &SignerWeight| s.address != c;

    assert_eq!(
        quorum::verify_weight(&signers, &without_c, 10, 10, Error::InsufficientWeight).unwrap_err(),
        Error::InsufficientWeight
    );

    let exact = quorum::verify_weight(&signers, &all, 10, 10, Error::InsufficientWeight).unwrap();
    assert_eq!(exact.approval_weight, 10);
    assert_eq!(exact.approvers, 3);
    assert_eq!(exact.remaining, 0);
    assert!(exact.met);

    // Exceeding the bar is a pass and the tally is the real sum, not clamped.
    let excess = quorum::verify_weight(&signers, &all, 8, 10, Error::ThresholdNotMet).unwrap();
    assert_eq!(excess.approval_weight, 10);
    assert_eq!(excess.approvers, 3);
    assert_eq!(excess.remaining, 0);
    assert!(excess.met);
}

#[test]
fn verify_weight_refuses_an_unrepresentable_sum() {
    let env = Env::default();
    let signers = vec![
        &env,
        sw(&Address::generate(&env), u32::MAX),
        sw(&Address::generate(&env), 1),
    ];
    let all = |_s: &SignerWeight| true;

    assert_eq!(
        quorum::verify_weight(&signers, &all, 1, u32::MAX, Error::InsufficientWeight).unwrap_err(),
        Error::Overflow
    );
}

#[test]
fn verify_proposal_weight_rejects_short_and_accepts_exact_and_excess() {
    // Threshold 8 with weights 4, 3, 3: two approvals are still short (7), the
    // third lands at 10, which both meets the bar and exceeds a lower one.
    let h = setup(&[4, 3, 3], 8);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(
        h.client.try_verify_proposal_weight(&id),
        Err(Ok(Error::InsufficientWeight))
    );

    h.client.approve(&h.signers[1], &id);
    assert_eq!(
        h.client.try_verify_proposal_weight(&id),
        Err(Ok(Error::InsufficientWeight))
    );

    h.client.approve(&h.signers[2], &id);
    let status = h.client.verify_proposal_weight(&id);
    assert_eq!(status.approval_weight, 10);
    assert_eq!(status.approvers, 3);
    assert_eq!(status.threshold, 8);
    assert_eq!(status.total_weight, 10);
    assert_eq!(status.remaining, 0);
    assert!(status.met);
}

#[test]
fn proposal_state_walks_pending_approved_executed() {
    // Weights 2, 1, 1 with threshold 3: the proposer alone is short.
    let h = setup(&[2, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Pending);
    assert_eq!(h.client.get_proposal(&id).rejection_weight, 0);

    // The approval that reaches the threshold moves Pending -> Approved.
    assert_eq!(h.client.approve(&h.signers[1], &id), 3);
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Approved);
    assert_count_event(&h.env, "proposal", "quorum", 1);

    // Execution moves Approved -> Executed, and both gates are now terminal.
    h.client.execute(&h.signers[2], &id);
    let stored = h.client.get_proposal(&id);
    assert!(stored.executed);
    assert_eq!(stored.state, ProposalState::Executed);
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Executed);
    assert_eq!(
        h.client.try_approve(&h.signers[2], &id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_eq!(
        h.client.try_reject(&h.signers[2], &id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_count_event(&h.env, "proposal", "executed", 1);
}

/// Count events with the given `(category, action)` topic pair.
fn assert_count_event(env: &Env, category: &str, action: &str, expected: u32) {
    assert_eq!(count_events(env, category, action), expected);
}

#[test]
fn rejection_threshold_rejects_the_proposal() {
    // Weights 2, 2, 1 with threshold 3: two rejecters carry enough weight.
    let h = setup(&[2, 2, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );

    assert_eq!(h.client.reject(&h.signers[1], &id), 2);
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Pending);
    // The batch path refuses a proposal that already has a rejection vote from
    // this signer, so one ballot per signer holds across both entrypoints.
    assert_eq!(
        h.client
            .try_approve_batch(&vec![&h.env, ba(&h.signers[1], id)]),
        Err(Ok(Error::AlreadySigned))
    );
    assert_eq!(h.client.reject(&h.signers[2], &id), 3);

    let stored = h.client.get_proposal(&id);
    assert_eq!(stored.state, ProposalState::Rejected);
    assert_eq!(stored.rejection_weight, 3);
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Rejected);
    assert_count_event(&h.env, "proposal", "rejected", 2);

    // Rejection is terminal: no further votes, batched votes or execution.
    assert_eq!(
        h.client.try_approve(&h.signers[0], &id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_eq!(
        h.client.try_reject(&h.signers[0], &id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_eq!(
        h.client
            .try_approve_batch(&vec![&h.env, ba(&h.signers[0], id)]),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert!(!h.client.get_proposal(&id).executed);
}

#[test]
fn a_signer_gets_one_ballot_across_approval_and_rejection() {
    let h = setup(&[1, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );

    // The proposer auto-approved at creation, so it cannot also reject.
    assert_eq!(
        h.client.try_reject(&h.signers[0], &id),
        Err(Ok(Error::AlreadySigned))
    );
    assert_eq!(h.client.reject(&h.signers[1], &id), 1);
    assert_eq!(
        h.client.try_approve(&h.signers[1], &id),
        Err(Ok(Error::AlreadySigned))
    );
    assert_eq!(
        h.client.try_reject(&h.signers[1], &id),
        Err(Ok(Error::AlreadySigned))
    );
    assert_eq!(h.client.get_proposal(&id).approval_weight, 1);
    assert_eq!(h.client.get_proposal(&id).rejection_weight, 1);
}

#[test]
fn only_signers_may_reject() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    let stranger = Address::generate(&h.env);
    assert_eq!(
        h.client.try_reject(&stranger, &id),
        Err(Ok(Error::NotASigner))
    );
    assert_eq!(h.client.get_proposal(&id).rejection_weight, 0);
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Pending);
}

#[test]
fn rejection_tally_follows_the_live_signer_set() {
    let h = setup(&[2, 2, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.reject(&h.signers[1], &id), 2);

    // Removing that signer leaves the remaining total weight (3) at the
    // threshold, so the removal itself is valid — but its rejection vote must
    // stop counting just as a removed approval does.
    h.client.remove_signer(&h.signers[0], &h.signers[1]);
    assert_eq!(h.client.get_proposal(&id).rejection_weight, 2);
    assert_eq!(h.client.reject(&h.signers[2], &id), 1);
    assert_eq!(h.client.get_proposal(&id).rejection_weight, 1);
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Pending);
}

#[test]
fn voting_deadline_closes_approvals_rejections_and_execution() {
    let h = setup(&[1, 1, 1], 3);
    h.env.ledger().set_timestamp(1_000);
    let id = h.client.propose_with_deadline(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
        &2_000,
    );
    assert_eq!(h.client.get_proposal(&id).expires_at, 2_000);
    assert_eq!(h.client.approve(&h.signers[1], &id), 2);
    // Still short of the threshold, so expiry must beat the weight gate.
    h.env.ledger().set_timestamp(2_000);

    assert_eq!(
        h.client.try_approve(&h.signers[2], &id),
        Err(Ok(Error::ProposalExpired))
    );
    assert_eq!(
        h.client.try_reject(&h.signers[2], &id),
        Err(Ok(Error::ProposalExpired))
    );
    assert_eq!(
        h.client
            .try_approve_batch(&vec![&h.env, ba(&h.signers[2], id)]),
        Err(Ok(Error::ProposalExpired))
    );
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::ProposalExpired))
    );
    // The view reports the deadline without a settling transaction...
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Expired);
    assert_eq!(h.client.get_proposal(&id).approval_weight, 2);

    // ...and anyone may record the terminal state.
    h.client.expire_proposal(&id);
    assert_eq!(h.client.get_proposal_state(&id), ProposalState::Expired);
    assert_eq!(
        h.client.try_expire_proposal(&id),
        Err(Ok(Error::InvalidProposalState))
    );
    assert_count_event(&h.env, "proposal", "expired", 1);
}

#[test]
fn expired_deadline_cannot_start_a_proposal_or_settle_an_open_one() {
    let h = setup(&[1, 1, 1], 2);
    h.env.ledger().set_timestamp(5_000);
    assert_eq!(
        h.client.try_propose_with_deadline(
            &h.signers[0],
            &symbol_short!("payment"),
            &payload(&h.env),
            &0,
            &5_000,
        ),
        Err(Ok(Error::ProposalExpired))
    );

    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    // A proposal with no voting deadline has nothing to settle.
    assert_eq!(
        h.client.try_expire_proposal(&id),
        Err(Ok(Error::InvalidProposalState))
    );

    let with_deadline = h.client.propose_with_deadline(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
        &6_000,
    );
    assert_eq!(
        h.client.try_expire_proposal(&with_deadline),
        Err(Ok(Error::TimelockNotExpired))
    );
}

#[test]
fn revoking_an_approval_recomputes_the_live_tally() {
    let h = setup(&[1, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 2);
    assert_eq!(h.client.get_proposal(&id).state, ProposalState::Pending);

    assert_eq!(h.client.revoke_approval(&h.signers[1], &id), 1);
    assert_eq!(h.client.get_proposal(&id).approval_weight, 1);
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );

    assert_eq!(h.client.approve(&h.signers[2], &id), 2);
    assert_eq!(h.client.revoke_approval(&h.signers[2], &id), 1);
    assert_eq!(h.client.approve(&h.signers[1], &id), 2);
    assert_eq!(h.client.approve(&h.signers[2], &id), 3);
    assert_eq!(h.client.get_proposal(&id).state, ProposalState::Approved);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn revoke_approval_is_limited_to_a_live_pending_ballot() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    let stranger = Address::generate(&h.env);
    assert_eq!(
        h.client.try_revoke_approval(&stranger, &id),
        Err(Ok(Error::NotASigner))
    );
    assert_eq!(
        h.client.try_revoke_approval(&h.signers[1], &id),
        Err(Ok(Error::NotFound))
    );
    assert_eq!(h.client.revoke_approval(&h.signers[0], &id), 0);
    assert_eq!(
        h.client.try_revoke_approval(&h.signers[0], &id),
        Err(Ok(Error::NotFound))
    );

    let approved = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &approved), 2);
    assert_eq!(
        h.client.get_proposal(&approved).state,
        ProposalState::Approved
    );
    assert_eq!(
        h.client.try_revoke_approval(&h.signers[1], &approved),
        Err(Ok(Error::InvalidProposalState))
    );
}

#[test]
fn quorum_shortfall_has_a_dedicated_error_code() {
    let h = setup(&[3, 1], 4);
    assert_eq!(
        h.client.try_verify_threshold(
            &h.signers[1],
            &vec![&h.env, h.signers[1].clone()],
            &payload(&h.env),
        ),
        Err(Ok(Error::QUORUM_NOT_MET))
    );
    assert_eq!(
        h.client.verify_threshold(
            &h.signers[0],
            &vec![&h.env, h.signers[1].clone()],
            &payload(&h.env),
        ),
        4
    );
}

#[test]
fn signer_changes_emit_canonical_topics() {
    use astroid_shared::events::topic;
    use soroban_sdk::testutils::Events;
    use soroban_sdk::TryFromVal;
    let h = setup(&[1, 1], 1);
    let newcomer = Address::generate(&h.env);
    h.client.add_signer(&h.signers[0], &newcomer, &3);

    let cat: Val = topic::SIGNER.into_val(&h.env);
    let act: Val = symbol_short!("added").into_val(&h.env);
    let payload = h
        .env
        .events()
        .all()
        .iter()
        .find(|(_, topics, _)| {
            topics.len() == 2
                && topics.get(0).unwrap().shallow_eq(&cat)
                && topics.get(1).unwrap().shallow_eq(&act)
        })
        .map(|(_, _, data)| <(Address, u32)>::try_from_val(&h.env, &data).unwrap());
    assert_eq!(payload, Some((newcomer, 3)));
}
#[test]
fn test_validate_multisig_threshold_success() {
    let env = Env::default();
    let s1 = Address::generate(&env);
    let s2 = Address::generate(&env);

    let signers = vec![
        &env,
        SignerWeight {
            address: s1.clone(),
            weight: 5,
        },
        SignerWeight {
            address: s2.clone(),
            weight: 5,
        },
    ];

    let approvals = vec![&env, s1.clone(), s2.clone()];
    let res = validate_multisig_threshold(&env, &signers, &approvals, 10);
    assert_eq!(res, Ok(10));
}

#[test]
fn test_validate_multisig_threshold_duplicate_signer() {
    let env = Env::default();
    let s1 = Address::generate(&env);

    let signers = vec![
        &env,
        SignerWeight {
            address: s1.clone(),
            weight: 5,
        },
    ];

    let approvals = vec![&env, s1.clone(), s1.clone()];
    let res = validate_multisig_threshold(&env, &signers, &approvals, 5);
    assert_eq!(res, Err(Error::AlreadySigned));
}

#[test]
fn test_validate_multisig_threshold_revoked_signer() {
    let env = Env::default();
    let s1 = Address::generate(&env);
    let s_revoked = Address::generate(&env);

    let signers = vec![
        &env,
        SignerWeight {
            address: s1.clone(),
            weight: 5,
        },
    ];

    let approvals = vec![&env, s_revoked];
    let res = validate_multisig_threshold(&env, &signers, &approvals, 5);
    assert_eq!(res, Err(Error::NotASigner));
}

#[test]
fn test_validate_multisig_threshold_zero_weight() {
    let env = Env::default();
    let s1 = Address::generate(&env);

    let signers = vec![
        &env,
        SignerWeight {
            address: s1.clone(),
            weight: 0,
        },
    ];

    let approvals = vec![&env, s1.clone()];
    let res = validate_multisig_threshold(&env, &signers, &approvals, 0);
    assert_eq!(res, Err(Error::InvalidSignerWeight));
}

#[test]
fn test_validate_multisig_threshold_quorum_not_met() {
    let env = Env::default();
    let s1 = Address::generate(&env);

    let signers = vec![
        &env,
        SignerWeight {
            address: s1.clone(),
            weight: 3,
        },
    ];

    let approvals = vec![&env, s1.clone()];
    let res = validate_multisig_threshold(&env, &signers, &approvals, 5);
    assert_eq!(res, Err(Error::QuorumNotMet));
}

#[test]
fn verify_signer_weights_entrypoint_pass_fail_and_duplicate_592() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register_contract(None, MultiSigContract);
    let client = MultiSigContractClient::new(&env, &contract_id);

    let s1 = Address::generate(&env);
    let s2 = Address::generate(&env);
    let outsider = Address::generate(&env);

    let signers = vec![
        &env,
        SignerWeight {
            address: s1.clone(),
            weight: 2,
        },
        SignerWeight {
            address: s2.clone(),
            weight: 3,
        },
    ];
    client.initialize(&signers, &4);

    // Pass: combined distinct signer weights (2 + 3 = 5 >= 4).
    let ok_approvals = vec![&env, s1.clone(), s2.clone()];
    assert_eq!(client.verify_signer_weights(&ok_approvals), 5);

    // Fail: insufficient weight (3 < 4).
    let low_approvals = vec![&env, s2.clone()];
    assert_eq!(
        client.try_verify_signer_weights(&low_approvals),
        Err(Ok(Error::QuorumNotMet))
    );

    // Fail: duplicate signer cannot double-count weight (2 + 2 rejected).
    let dup_approvals = vec![&env, s1.clone(), s1.clone()];
    assert_eq!(
        client.try_verify_signer_weights(&dup_approvals),
        Err(Ok(Error::AlreadySigned))
    );

    // Fail: non-member signer rejected.
    let bad_approvals = vec![&env, s2.clone(), outsider];
    assert_eq!(
        client.try_verify_signer_weights(&bad_approvals),
        Err(Ok(Error::NotASigner))
    );
}

// --- Issue #584: proposal lifecycle events ---

use astroid_shared::events::{
    ProposalLifecycle, PROPOSAL_STAGE_APPROVED, PROPOSAL_STAGE_CREATED, PROPOSAL_STAGE_EXECUTED,
};

/// Every `("proposal", "lifecycle", id)` payload for `proposal_id` currently
/// in the event log.
fn lifecycle_events(env: &Env, proposal_id: u64) -> std::vec::Vec<ProposalLifecycle> {
    let category: Val = symbol_short!("proposal").into_val(env);
    let action: Val = Symbol::new(env, "lifecycle").into_val(env);
    env.events()
        .all()
        .iter()
        .filter(|(_, topics, _)| {
            topics.len() == 3 && topics.contains(category) && topics.contains(action)
        })
        .map(|(_, _, data)| ProposalLifecycle::try_from_val(env, &data).unwrap())
        .filter(|e| e.proposal_id == proposal_id)
        .collect()
}

fn lifecycle_stage(env: &Env, proposal_id: u64, stage: Symbol) -> Option<ProposalLifecycle> {
    lifecycle_events(env, proposal_id)
        .into_iter()
        .find(|e| e.stage == stage)
}

#[test]
fn proposal_creation_approval_and_execution_emit_lifecycle_events() {
    let h = setup(&[1, 1, 1], 2);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(
        lifecycle_stage(&h.env, id, PROPOSAL_STAGE_CREATED),
        Some(ProposalLifecycle {
            proposal_id: id,
            actor: h.signers[0].clone(),
            stage: PROPOSAL_STAGE_CREATED,
            approval_weight: 1,
            threshold: 2,
            executed: false,
        })
    );
    assert_event(&h.env, symbol_short!("proposal"), symbol_short!("created"));

    h.client.approve(&h.signers[1], &id);
    assert_eq!(
        lifecycle_stage(&h.env, id, PROPOSAL_STAGE_APPROVED),
        Some(ProposalLifecycle {
            proposal_id: id,
            actor: h.signers[1].clone(),
            stage: PROPOSAL_STAGE_APPROVED,
            approval_weight: 2,
            threshold: 2,
            executed: false,
        })
    );

    h.client.execute(&h.signers[2], &id);
    assert_eq!(
        lifecycle_stage(&h.env, id, PROPOSAL_STAGE_EXECUTED),
        Some(ProposalLifecycle {
            proposal_id: id,
            actor: h.signers[2].clone(),
            stage: PROPOSAL_STAGE_EXECUTED,
            approval_weight: 2,
            threshold: 2,
            executed: true,
        })
    );
    assert_event(&h.env, symbol_short!("proposal"), symbol_short!("executed"));
}

#[test]
fn batch_approvals_emit_one_lifecycle_event_per_approval() {
    let h = setup(&[1, 1, 1], 3);
    let first = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    let second = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    h.client.approve_batch(&vec![
        &h.env,
        ba(&h.signers[1], first),
        ba(&h.signers[1], second),
    ]);
    for id in [first, second] {
        let approved =
            lifecycle_stage(&h.env, id, PROPOSAL_STAGE_APPROVED).expect("approval lifecycle event");
        assert_eq!(approved.actor, h.signers[1]);
        assert_eq!(approved.approval_weight, 2);
        assert_eq!(approved.threshold, 3);
        assert!(!approved.executed);
    }
}

#[test]
fn a_failed_execution_emits_no_lifecycle_event() {
    let h = setup(&[1, 1, 1], 3);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );
    assert_eq!(lifecycle_stage(&h.env, id, PROPOSAL_STAGE_EXECUTED), None);
}

#[test]
fn test_validate_multisig_threshold_duplicate_signer_rejected() {
    let env = Env::default();
    let s1 = Address::generate(&env);

    let signers = vec![
        &env,
        SignerWeight {
            address: s1.clone(),
            weight: 1,
        },
    ];

    let approvals = vec![&env, s1.clone(), s1.clone()];
    let res = validate_multisig_threshold(&env, &signers, &approvals, 1);
    assert_eq!(res, Err(Error::AlreadySigned));
}

#[test]
fn readded_signer_old_approval_does_not_resurrect() {
    let h = setup(&[1, 2, 2, 2], 4);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 3);

    h.client.remove_signer(&h.signers[0], &h.signers[1]);
    h.client.add_signer(&h.signers[0], &h.signers[1], &3);

    // The pre-removal ballot is gone: 1 (proposer) is short of 4 even though
    // the re-added signer now weighs 3.
    assert_eq!(
        h.client.try_execute(&h.signers[0], &id),
        Err(Ok(Error::InsufficientWeight))
    );
    assert_eq!(h.client.approve(&h.signers[1], &id), 4);
    h.client.execute(&h.signers[0], &id);
    assert!(h.client.get_proposal(&id).executed);
}

#[test]
fn readded_signer_old_rejection_does_not_block_voting() {
    let h = setup(&[1, 2, 2, 2], 4);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    h.client.reject(&h.signers[1], &id);

    h.client.remove_signer(&h.signers[0], &h.signers[1]);
    h.client.add_signer(&h.signers[0], &h.signers[1], &2);

    assert_eq!(h.client.approve(&h.signers[1], &id), 3);
    assert_eq!(
        h.client.try_approve(&h.signers[1], &id),
        Err(Ok(Error::AlreadySigned))
    );
}

#[test]
fn signer_removal_keeps_votes_on_settled_proposals() {
    let h = setup(&[2, 2, 2], 4);
    let id = h.client.propose(
        &h.signers[0],
        &symbol_short!("payment"),
        &payload(&h.env),
        &0,
    );
    h.client.approve(&h.signers[1], &id);
    h.client.execute(&h.signers[0], &id);

    h.client.remove_signer(&h.signers[0], &h.signers[2]);
    let p = h.client.get_proposal(&id);
    assert!(p.executed);
    assert_eq!(p.approval_weight, 4);
}

/// Issue #725: the emergency lock must stop every signer-set/threshold
/// mutation, not just proposal creation/approval/execution. Before this fix,
/// `add_signer`, `remove_signer`, `set_threshold` and `finalize_threshold`
/// were reachable while the lock was engaged.
#[test]
fn emergency_lock_blocks_signer_and_threshold_mutations() {
    let h = setup(&[1, 1, 1], 2);
    h.client.set_emergency_lock(&h.signers[0], &true);
    assert!(h.client.is_locked());

    let new_signer = Address::generate(&h.env);
    assert_eq!(
        h.client.try_add_signer(&h.signers[0], &new_signer, &1),
        Err(Ok(Error::EmergencyLock))
    );
    assert_eq!(
        h.client.try_remove_signer(&h.signers[0], &h.signers[2]),
        Err(Ok(Error::EmergencyLock))
    );
    assert_eq!(
        h.client.try_set_threshold(&h.signers[0], &3),
        Err(Ok(Error::EmergencyLock))
    );

    // Unlock, propose a threshold change, re-lock before it can finalize.
    h.client.set_emergency_lock(&h.signers[0], &false);
    h.client.set_threshold(&h.signers[0], &3);
    h.client.set_emergency_lock(&h.signers[0], &true);
    assert_eq!(
        h.client.try_finalize_threshold(&h.signers[0]),
        Err(Ok(Error::EmergencyLock))
    );

    // Every mutation succeeds again once the lock is released.
    h.client.set_emergency_lock(&h.signers[0], &false);
    h.client.add_signer(&h.signers[0], &new_signer, &1);
    assert_eq!(h.client.get_signers().len(), 4);
    h.client.remove_signer(&h.signers[0], &new_signer);
    assert_eq!(h.client.get_signers().len(), 3);
}

// ---------------------------------------------------------------------------
// Issue #616: strict multi-signature threshold verification — active signer
// membership at snapshot time, duplicate-signer rejection in one approval
// batch, and a dedicated error code.
//
// The suite above already covers this extensively (e.g.
// `duplicate_signer_rejected_on_init`, `double_approval_rejected`,
// `duplicate_approval_cannot_stack_weight`, `non_signer_cannot_propose_or_approve`,
// `approval_from_removed_signer_no_longer_counts`,
// `removed_signer_approval_does_not_count_in_batch`); this test pins the
// issue's literal acceptance criteria — duplicate signers within a single
// batch, and a removed signer failing the active-membership check — against
// the dedicated error codes it asks for.
// ---------------------------------------------------------------------------

#[test]
fn verify_signer_weights_rejects_duplicate_signers_in_one_batch() {
    let h = setup(&[2, 2, 2], 3);
    let batch = vec![&h.env, h.signers[0].clone(), h.signers[0].clone()];
    assert_eq!(
        h.client.try_verify_signer_weights(&batch),
        Err(Ok(Error::AlreadySigned))
    );
}

#[test]
fn verify_signer_weights_rejects_a_signer_removed_since_the_snapshot() {
    let h = setup(&[2, 2, 2], 3);
    h.client.remove_signer(&h.signers[0], &h.signers[2]);
    let batch = vec![&h.env, h.signers[2].clone()];
    assert_eq!(
        h.client.try_verify_signer_weights(&batch),
        Err(Ok(Error::NotASigner))
    );
}

#[test]
fn verify_signer_weights_accepts_the_current_active_signer_set() {
    let h = setup(&[2, 2, 2], 3);
    let batch = vec![&h.env, h.signers[0].clone(), h.signers[1].clone()];
    assert_eq!(h.client.verify_signer_weights(&batch), 4);
}
