//! Error propagation across contract boundaries (Issue #659).
//!
//! `error_codes.rs` pins the wire number of each canonical code. These tests
//! pin the other half: that the authorization and limit refusals an agent most
//! needs to interpret (`POLICY_DENIED`, `UNAUTHORIZED`, the policy owner check)
//! surface from the public entrypoints as the intended shared [`Error`] variant
//! under invalid state, rather than as a host trap or a generic code.

use astroid_shared::errors::Error;
use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String};

use astroid_policy::{PolicyContract, PolicyContractClient, TransactionPayload};
use astroid_treasury::{TreasuryContract, TreasuryContractClient};

fn code_of<T: std::fmt::Debug, C: std::fmt::Debug>(
    result: Result<Result<T, C>, Result<Error, soroban_sdk::InvokeError>>,
) -> u32 {
    match result {
        Err(Ok(e)) => e.code(),
        other => panic!("expected a contract error, got {:?}", other),
    }
}

fn policy_with_limit<'a>(env: &Env, owner: &Address, limit: i128) -> PolicyContractClient<'a> {
    let id = env.register_contract(None, PolicyContract);
    let policy = PolicyContractClient::new(env, &id);
    policy.initialize();
    policy.register_policy(
        owner,
        &String::from_str(env, "p"),
        &BytesN::from_array(env, &[3; 32]),
        &limit,
        &None,
        &None,
        &0,
        &None,
    );
    policy
}

#[test]
fn a_denied_spending_request_reports_policy_denied() {
    let env = Env::default();
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let policy = policy_with_limit(&env, &owner, 1_000);
    let pid = String::from_str(&env, "p");
    let payload = |amount: i128| TransactionPayload {
        asset: Address::generate(&env),
        recipient: Address::generate(&env),
        amount,
    };

    // Within the ceiling passes; over it is the generic business refusal.
    policy.validate_agent_spending_request(&pid, &payload(1_000));
    let res = policy.try_validate_agent_spending_request(&pid, &payload(1_001));
    assert_eq!(code_of(res), Error::PolicyDenied.code());

    // A malformed amount is not a policy refusal and must not be reported as one.
    let res = policy.try_validate_agent_spending_request(&pid, &payload(0));
    assert_eq!(code_of(res), Error::InvalidAmount.code());
}

#[test]
fn a_non_owner_mutating_a_policy_reports_the_unauthorized_signer_code() {
    let env = Env::default();
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let stranger = Address::generate(&env);
    let policy = policy_with_limit(&env, &owner, 1_000);
    let pid = String::from_str(&env, "p");

    let res = policy.try_set_enabled(&stranger, &pid, &false);
    assert_eq!(code_of(res), Error::PolicyUnauthorizedSigner.code());
    let res = policy.try_record_velocity_spend(&stranger, &pid, &owner, &1);
    assert_eq!(code_of(res), Error::PolicyUnauthorizedSigner.code());
    // The refusal changed nothing: the owner can still operate the policy.
    policy.set_enabled(&owner, &pid, &true);
}

#[test]
fn a_non_admin_configuring_the_treasury_reports_unauthorized() {
    let env = Env::default();
    env.mock_all_auths();
    let id = env.register_contract(None, TreasuryContract);
    let treasury = TreasuryContractClient::new(&env, &id);
    let admin = Address::generate(&env);
    let stranger = Address::generate(&env);
    treasury.initialize(&String::from_str(&env, "acme"), &admin);

    let res = treasury.try_set_policy(&stranger, &Address::generate(&env));
    assert_eq!(code_of(res), Error::Unauthorized.code());
    let res = treasury.try_add_approved_asset(&stranger, &Address::generate(&env));
    assert_eq!(code_of(res), Error::Unauthorized.code());
    assert_ne!(Error::Unauthorized.code(), Error::PolicyDenied.code());
}
