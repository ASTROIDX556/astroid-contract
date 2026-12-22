//! End-to-end integration test suite for proposal voting and multisig execution flow.
//! Covers proposal creation, multi-party voting, threshold evaluation, timelock, and multisig execution.

use astroid_multisig::{MultiSigContract, MultiSigContractClient, SignerWeight};
use astroid_proposal::{ProposalContract, ProposalContractClient, ProposalState, ProposalTiming};
use astroid_shared::errors::Error;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{vec, Address, Env, String, Vec};

struct FlowHarness {
    env: Env,
    multisig_client: MultiSigContractClient<'static>,
    proposal_client: ProposalContractClient<'static>,
    proposer: Address,
    signers: Vec<Address>,
}

fn setup_flow(weights: &[u32], threshold: u32, timelock: u64) -> FlowHarness {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_000);

    let mut signers_vec = std::vec::Vec::new();
    let mut soroban_signers = Vec::new(&env);
    for &w in weights {
        let addr = Address::generate(&env);
        signers_vec.push(addr.clone());
        soroban_signers.push_back(SignerWeight {
            address: addr,
            weight: w,
        });
    }

    let multisig_id = env.register_contract(None, MultiSigContract);
    let multisig_client = MultiSigContractClient::new(&env, &multisig_id);
    multisig_client.initialize(&soroban_signers, &threshold);

    let proposal_id = env.register_contract(None, ProposalContract);
    let proposal_client = ProposalContractClient::new(&env, &proposal_id);
    proposal_client.initialize(&timelock, &multisig_id);

    let proposer = Address::generate(&env);

    let mut approvers_soroban = Vec::new(&env);
    for a in &signers_vec {
        approvers_soroban.push_back(a.clone());
    }

    FlowHarness {
        env,
        multisig_client,
        proposal_client,
        proposer,
        signers: approvers_soroban,
    }
}

#[test]
fn test_multisig_proposal_complete_lifecycle() {
    let h = setup_flow(&[1, 1, 1], 2, 0);

    let timing = ProposalTiming {
        voting_duration: 0,
        expires_at: 5_000,
        grace_period: 0,
    };

    let proposal_id = h.proposal_client.create(
        &h.proposer,
        &String::from_str(&h.env, "acme"),
        &String::from_str(&h.env, "wallet-1"),
        &String::from_str(&h.env, "policy-1"),
        &h.signers,
        &vec![&h.env],
        &2,
        &vec![&h.env],
        &timing,
    );

    assert_eq!(
        h.proposal_client.state(&proposal_id),
        ProposalState::Pending
    );

    let s0 = h.signers.get(0).unwrap();
    let s1 = h.signers.get(1).unwrap();

    h.proposal_client.approve(&s0, &proposal_id);
    let state_after_s0 = h.proposal_client.state(&proposal_id);
    assert_eq!(state_after_s0, ProposalState::Pending);

    let approvals = h.proposal_client.approve(&s1, &proposal_id);
    assert_eq!(approvals, 2);
    let state_after_s1 = h.proposal_client.state(&proposal_id);
    assert_eq!(state_after_s1, ProposalState::Approved);

    h.proposal_client.execute(&h.proposer, &proposal_id);
    let state_after_exec = h.proposal_client.state(&proposal_id);
    assert_eq!(state_after_exec, ProposalState::Executed);

    h.proposal_client.close(&h.proposer, &proposal_id);
    assert_eq!(h.proposal_client.state(&proposal_id), ProposalState::Closed);
}

#[test]
fn test_multisig_proposal_threshold_edge_cases() {
    let h = setup_flow(&[2, 2, 1], 3, 0);

    let timing = ProposalTiming {
        voting_duration: 0,
        expires_at: 10_000,
        grace_period: 0,
    };

    let proposal_id = h.proposal_client.create(
        &h.proposer,
        &String::from_str(&h.env, "acme"),
        &String::from_str(&h.env, "wallet-1"),
        &String::from_str(&h.env, "policy-1"),
        &h.signers,
        &vec![&h.env],
        &2,
        &vec![&h.env],
        &timing,
    );

    let s0 = h.signers.get(0).unwrap();
    let s2 = h.signers.get(2).unwrap();

    // Approver 0 (weight 2) + Approver 2 (weight 1) = 3 (exact threshold met)
    h.proposal_client.approve(&s0, &proposal_id);
    h.proposal_client.approve(&s2, &proposal_id);
    assert_eq!(
        h.proposal_client.state(&proposal_id),
        ProposalState::Approved
    );

    // Execution succeeds
    h.proposal_client.execute(&h.proposer, &proposal_id);
    let state_after_exec2 = h.proposal_client.state(&proposal_id);
    assert_eq!(state_after_exec2, ProposalState::Executed);
}

#[test]
fn test_multisig_proposal_insufficient_votes() {
    let h = setup_flow(&[1, 1, 1], 2, 0);

    let timing = ProposalTiming {
        voting_duration: 0,
        expires_at: 10_000,
        grace_period: 0,
    };

    let proposal_id = h.proposal_client.create(
        &h.proposer,
        &String::from_str(&h.env, "acme"),
        &String::from_str(&h.env, "wallet-1"),
        &String::from_str(&h.env, "policy-1"),
        &h.signers,
        &vec![&h.env],
        &2,
        &vec![&h.env],
        &timing,
    );

    let s0 = h.signers.get(0).unwrap();
    h.proposal_client.approve(&s0, &proposal_id);

    // Only 1 vote when threshold is 2
    let res = h.proposal_client.try_execute(&h.proposer, &proposal_id);
    assert_eq!(res, Err(Ok(Error::ProposalNotApproved)));
}

#[test]
fn test_multisig_proposal_expired() {
    let h = setup_flow(&[1, 1, 1], 2, 0);

    let timing = ProposalTiming {
        voting_duration: 0,
        expires_at: 2_000,
        grace_period: 0,
    };

    let proposal_id = h.proposal_client.create(
        &h.proposer,
        &String::from_str(&h.env, "acme"),
        &String::from_str(&h.env, "wallet-1"),
        &String::from_str(&h.env, "policy-1"),
        &h.signers,
        &vec![&h.env],
        &2,
        &vec![&h.env],
        &timing,
    );

    // Advance ledger timestamp past expires_at (2000)
    h.env.ledger().set_timestamp(2_500);

    let s0 = h.signers.get(0).unwrap();
    let _s1 = h.signers.get(1).unwrap();

    let res_approve = h.proposal_client.try_approve(&s0, &proposal_id);
    // An expired proposal records no approval and settles as Expired.
    assert_eq!(res_approve, Ok(Ok(0)));

    let res_exec = h.proposal_client.try_execute(&h.proposer, &proposal_id);
    assert_eq!(res_exec, Err(Ok(Error::ProposalExpired)));
    assert_eq!(
        h.proposal_client.state(&proposal_id),
        ProposalState::Expired
    );
}
