//! Policy rule validation for time-locked proposal execution (Issue #643).
//!
//! Integration tests for proposal execution validation helpers that ensure
//! execution requests respect mandatory time-lock durations and quorum
//! constraints before dispatching state changes to target modules.
//!
//! Each scenario deploys a real multisig with weighted signers next to the
//! proposal contract, escrows a real SAC-token deposit behind the vote, and
//! verifies both premature execution refusal and valid execution after time-lock
//! expiry. The `can_execute` view must agree with the entrypoint in every case.

use astroid_multisig::{MultiSigContract, MultiSigContractClient, SignerWeight};
use astroid_proposal::{ProposalContract, ProposalContractClient, ProposalState, ProposalTiming};
use astroid_shared::errors::Error;
use astroid_shared::types::AssetAmount;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{token, vec, Address, Env, String, Vec};

/// Ledger timestamp the harness starts every scenario at.
const START: u64 = 1_000;
/// The mandatory cooling-off period every scenario configures.
const TIMELOCK: u64 = 3_600;
/// Token deposit escrowed behind the proposal.
const DEPOSIT: i128 = 5_000;

struct Harness {
    env: Env,
    multisig: MultiSigContractClient<'static>,
    proposals: ProposalContractClient<'static>,
    asset: Address,
    proposer: Address,
    /// Weight 3; needed with bob (2) to reach threshold 4.
    alice: Address,
    /// Weight 2; can reach threshold 4 with alice (3) or carol + bob (1+2=3).
    bob: Address,
    /// Weight 1; alone insufficient.
    carol: Address,
    contract: Address,
}

/// Deploy a 3/2/1-weighted multisig with `multisig_threshold`, and a proposal
/// contract bound to it with the specified `proposal_timelock`.
fn setup(multisig_threshold: u32, proposal_timelock: u64) -> Harness {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.sequence_number = 1;
        l.timestamp = START;
    });

    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let carol = Address::generate(&env);

    let multisig_id = env.register_contract(None, MultiSigContract);
    let multisig = MultiSigContractClient::new(&env, &multisig_id);
    let mut signers = Vec::new(&env);
    signers.push_back(SignerWeight {
        address: alice.clone(),
        weight: 3,
    });
    signers.push_back(SignerWeight {
        address: bob.clone(),
        weight: 2,
    });
    signers.push_back(SignerWeight {
        address: carol.clone(),
        weight: 1,
    });
    multisig.initialize(&signers, &multisig_threshold);

    let contract_id = env.register_contract(None, ProposalContract);
    let proposals = ProposalContractClient::new(&env, &contract_id);
    proposals.initialize(&proposal_timelock, &multisig_id);

    let asset = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();
    let proposer = Address::generate(&env);
    token::StellarAssetClient::new(&env, &asset).mint(&proposer, &100_000);

    Harness {
        env,
        multisig,
        proposals,
        asset,
        proposer,
        alice,
        bob,
        carol,
        contract: contract_id,
    }
}

/// Create a proposal escrowed behind a specified approval threshold.
/// Defaults to two-of-three approval threshold if threshold is None.
fn create(h: &Harness, _timelock: u64) -> u64 {
    create_with_threshold(h, 2)
}

/// Create a proposal with a specified approval threshold.
fn create_with_threshold(h: &Harness, threshold: u32) -> u64 {
    let mut approvers = Vec::new(&h.env);
    approvers.push_back(h.alice.clone());
    approvers.push_back(h.bob.clone());
    approvers.push_back(h.carol.clone());

    let deposit: Vec<AssetAmount> = vec![
        &h.env,
        AssetAmount {
            asset: h.asset.clone(),
            amount: DEPOSIT,
        },
    ];

    h.proposals.create(
        &h.proposer,
        &String::from_str(&h.env, "acme"),
        &String::from_str(&h.env, "wallet-1"),
        &String::from_str(&h.env, "policy-1"),
        &approvers,
        &vec![&h.env],
        &threshold,
        &deposit,
        &ProposalTiming {
            voting_duration: 0,
            expires_at: START + 100_000,
            grace_period: 0,
        },
    )
}

fn balance(h: &Harness, who: &Address) -> i128 {
    token::TokenClient::new(&h.env, &h.asset).balance(who)
}

/// Advance the mock ledger to `sequence` / `timestamp` together, as the host
/// fixes them for a real invocation.
fn advance(h: &Harness, sequence: u32, timestamp: u64) {
    h.env.ledger().with_mut(|l| {
        l.sequence_number = sequence;
        l.timestamp = timestamp;
    });
}

fn approve_to_threshold(h: &Harness, id: u64) {
    h.proposals.approve(&h.alice, &id);
    h.proposals.approve(&h.bob, &id);
    assert_eq!(h.proposals.state(&id), ProposalState::Approved);
}

#[test]
fn timelock_blocks_execution_before_delay_expires() {
    let h = setup(4, TIMELOCK);
    let id = create(&h, TIMELOCK);

    // Deposit is held by the contract from creation onwards.
    assert_eq!(balance(&h, &h.contract), DEPOSIT);
    assert_eq!(balance(&h, &h.proposer), 100_000 - DEPOSIT);

    approve_to_threshold(&h, id);
    let release = START + TIMELOCK;

    // One second before the release instant: refused with the dedicated
    // premature-execution code, the proposal stays `Approved` and the deposit
    // stays put.
    advance(&h, 2, release - 1);
    assert!(!h.proposals.can_execute(&id));
    assert_eq!(
        h.proposals.try_execute(&h.proposer, &id),
        Err(Ok(Error::TimelockNotExpired))
    );
    assert_eq!(h.proposals.state(&id), ProposalState::Approved);
    assert_eq!(balance(&h, &h.contract), DEPOSIT);
    assert_eq!(balance(&h, &h.proposer), 100_000 - DEPOSIT);
}

#[test]
fn timelock_allows_execution_at_exact_release_instant() {
    let h = setup(4, TIMELOCK);
    let id = create(&h, TIMELOCK);

    approve_to_threshold(&h, id);
    let release = START + TIMELOCK;

    // At the exact release instant: execution succeeds, proposal moves to
    // `Executed`, and the deposit returns to the proposer.
    advance(&h, 2, release);
    assert!(h.proposals.can_execute(&id));
    h.proposals.execute(&h.proposer, &id);

    assert_eq!(h.proposals.state(&id), ProposalState::Executed);
    assert_eq!(balance(&h, &h.proposer), 100_000);
    assert_eq!(balance(&h, &h.contract), 0);
}

#[test]
fn timelock_allows_execution_after_delay_expires() {
    let h = setup(4, TIMELOCK);
    let id = create(&h, TIMELOCK);

    approve_to_threshold(&h, id);
    let release = START + TIMELOCK;

    // One second after the release instant: execution succeeds.
    advance(&h, 2, release + 1);
    assert!(h.proposals.can_execute(&id));
    h.proposals.execute(&h.proposer, &id);

    assert_eq!(h.proposals.state(&id), ProposalState::Executed);
}

#[test]
fn timelock_allows_immediate_execution_when_disabled() {
    let h = setup(4, 0); // timelock disabled
    let id = create(&h, 0);

    approve_to_threshold(&h, id);

    // With a disabled timelock, execution is allowed immediately after approval.
    advance(&h, 2, START);
    assert!(h.proposals.can_execute(&id));
    h.proposals.execute(&h.proposer, &id);

    assert_eq!(h.proposals.state(&id), ProposalState::Executed);
}

#[test]
fn quorum_validation_blocks_execution_with_insufficient_approvals() {
    let h = setup(4, 0); // no timelock, focus on quorum
    let id = create(&h, 0);

    // Only one approval (Alice's weight 3) is insufficient for threshold 2 on
    // a 3-person allow-list. The quorum is ceil(3 * 50 / 100) = 2 votes.
    h.proposals.approve(&h.alice, &id);
    assert_eq!(h.proposals.state(&id), ProposalState::Pending);
    assert!(!h.proposals.can_execute(&id));
    assert_eq!(
        h.proposals.try_execute(&h.proposer, &id),
        Err(Ok(Error::ProposalNotApproved))
    );

    // With a second approval, we reach the threshold and move to `Approved`.
    h.proposals.approve(&h.bob, &id);
    assert_eq!(h.proposals.state(&id), ProposalState::Approved);

    // But the participation quorum (at least 2 out of 3 voters) must have
    // actually voted. Only Alice and Bob voted (2 votes), so quorum is met.
    // The proposal should execute.
    assert!(h.proposals.can_execute(&id));
    h.proposals.execute(&h.proposer, &id);
    assert_eq!(h.proposals.state(&id), ProposalState::Executed);
}

#[test]
fn majority_requirement_ensures_strict_majority_on_execution() {
    let h = setup(1, 0); // threshold 1, but majority check still applies
    let id = create_with_threshold(&h, 1);

    // With a 3-person allow-list, a strict majority is > 1.5, so at least 2 votes.
    // With a threshold of 1, Alice alone reaches the threshold and moves to Approved.
    h.proposals.approve(&h.alice, &id);
    assert_eq!(h.proposals.state(&id), ProposalState::Approved); // Threshold met

    // However, can_execute checks for strict majority, so only 1 out of 3 is not
    // a majority. Execution should fail.
    assert!(!h.proposals.can_execute(&id));
    assert_eq!(
        h.proposals.try_execute(&h.proposer, &id),
        Err(Ok(Error::ThresholdNotMet))
    );

    // Add a second approval (Bob) to form a majority (2 out of 3).
    h.proposals.approve(&h.bob, &id);
    assert!(h.proposals.can_execute(&id));
    h.proposals.execute(&h.proposer, &id);
    assert_eq!(h.proposals.state(&id), ProposalState::Executed);
}

#[test]
fn timelock_and_quorum_validation_together() {
    let h = setup(4, TIMELOCK);
    let id = create(&h, TIMELOCK);

    // Approvals reach threshold (Alice + Bob = 3+2 = 5 >= 4).
    approve_to_threshold(&h, id);

    // Now at the release instant: both gates pass and execution succeeds.
    let release = START + TIMELOCK;
    advance(&h, 3, release);
    assert!(h.proposals.can_execute(&id));
    h.proposals.execute(&h.proposer, &id);
    assert_eq!(h.proposals.state(&id), ProposalState::Executed);
}

#[test]
fn can_execute_view_matches_entrypoint_behavior() {
    let h = setup(4, TIMELOCK);
    let id = create(&h, TIMELOCK);

    approve_to_threshold(&h, id);
    let release = START + TIMELOCK;

    // Before release: can_execute is false, entrypoint refuses
    advance(&h, 2, release - 1);
    assert!(!h.proposals.can_execute(&id));
    assert_eq!(
        h.proposals.try_execute(&h.proposer, &id),
        Err(Ok(Error::TimelockNotExpired))
    );

    // At release: can_execute is true, entrypoint succeeds
    advance(&h, 2, release);
    assert!(h.proposals.can_execute(&id));
    h.proposals.execute(&h.proposer, &id);
    assert_eq!(h.proposals.state(&id), ProposalState::Executed);
    assert!(h.proposals.can_execute(&id) == false); // No longer in Approved state
}

#[test]
fn release_at_view_reports_the_exact_release_instant() {
    let h = setup(4, TIMELOCK);
    let id = create(&h, TIMELOCK);

    approve_to_threshold(&h, id);

    // The release_at view should report START + TIMELOCK.
    let release = h.proposals.release_at(&id);
    assert_eq!(release, START + TIMELOCK);

    // At that instant, the timelock_status view shows released = true.
    advance(&h, 2, release);
    let status = h.proposals.timelock_status(&id);
    assert!(status.released);
    assert_eq!(status.remaining, 0);

    // One second before, remaining should be 1.
    advance(&h, 2, release - 1);
    let status = h.proposals.timelock_status(&id);
    assert!(!status.released);
    assert_eq!(status.remaining, 1);
}

#[test]
fn timelock_applies_uniformly_to_all_proposals() {
    // The contract has a global timelock configured at setup
    let h = setup(4, TIMELOCK);
    let id1 = create(&h, 0); // timelock parameter is ignored; global timelock applies
    let id2 = create(&h, 0);

    approve_to_threshold(&h, id1);
    approve_to_threshold(&h, id2);

    // Both proposals reach Approved at START.
    // Before release: neither can execute.
    advance(&h, 2, START);
    assert!(!h.proposals.can_execute(&id1));
    assert!(!h.proposals.can_execute(&id2));

    // After release: both can execute.
    let release = START + TIMELOCK;
    advance(&h, 2, release);
    assert!(h.proposals.can_execute(&id1));
    assert!(h.proposals.can_execute(&id2));
}

#[test]
fn premature_execution_does_not_change_state_or_move_funds() {
    let h = setup(4, TIMELOCK);
    let id = create(&h, TIMELOCK);

    approve_to_threshold(&h, id);
    let release = START + TIMELOCK;
    let initial_deposit = balance(&h, &h.contract);
    let initial_proposer_balance = balance(&h, &h.proposer);

    // Attempt execution one second before release.
    advance(&h, 2, release - 1);
    assert_eq!(
        h.proposals.try_execute(&h.proposer, &id),
        Err(Ok(Error::TimelockNotExpired))
    );

    // State and balances unchanged.
    assert_eq!(h.proposals.state(&id), ProposalState::Approved);
    assert_eq!(balance(&h, &h.contract), initial_deposit);
    assert_eq!(balance(&h, &h.proposer), initial_proposer_balance);
}
