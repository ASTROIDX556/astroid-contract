//! Cross-contract coverage for the value-moving guards (Issues #271, #272,
//! #275, #276).
//!
//! - Registry: only an org owner (or admin) may move a module onto a new
//!   version, and a successful upgrade publishes `RegistryModuleUpgraded`.
//! - Budget: spends accumulate against a per-asset limit; a breach and an
//!   aggregate that would overflow `i128` are both refused without touching
//!   the recorded spend.
//! - Escrow: a multi-party escrow only releases after its approval threshold
//!   is met, and the sender can still refund after the deadline when the
//!   condition is never satisfied.

use astroid_budget::{BudgetContract, BudgetContractClient, Period};
use astroid_escrow::{EscrowContract, EscrowContractClient, EscrowState, ReleaseConditionConfig};
use astroid_registry::{RegistryContract, RegistryContractClient};
use astroid_shared::errors::{BudgetError, Error};
use astroid_shared::math::{checked_add, checked_div, checked_mul, checked_sub};
use astroid_shared::types::{AssetAmount, ModuleKind};
use astroid_shared::AstroidError;
use soroban_sdk::{
    testutils::{Address as _, Events, Ledger},
    token, vec, Address, BytesN, Env, IntoVal, String, Symbol, Val, Vec,
};

const START: u64 = 1_000;
const GRACE: u64 = 1_000;

fn event_published(env: &Env, variant: &str) -> bool {
    let want: Val = Symbol::new(env, variant).into_val(env);
    env.events()
        .all()
        .iter()
        .any(|(_contract, topics, _data)| topics.contains(want))
}

// ---------------------------------------------------------------------------
// Shared math (#271)
// ---------------------------------------------------------------------------

#[test]
fn shared_math_maps_failures_to_contract_errors() {
    let overflow: Result<i128, AstroidError> = checked_add(i128::MAX, 1);
    assert_eq!(overflow, Err(Error::Overflow));
    assert_eq!(checked_sub(i128::MIN, 1), Err(Error::Overflow));
    assert_eq!(checked_mul(i128::MAX, 2), Err(Error::Overflow));
    assert_eq!(checked_div(1, 0), Err(Error::InvalidInput));
    assert_eq!(checked_div(i128::MIN, -1), Err(Error::Overflow));
    assert_eq!(
        astroid_shared::checked_add_u128(u128::MAX, 1),
        Err(Error::Overflow)
    );
    assert_eq!(
        astroid_shared::checked_div_u128(1, 0),
        Err(Error::InvalidInput)
    );
}

// ---------------------------------------------------------------------------
// Registry upgrades (#272)
// ---------------------------------------------------------------------------

struct RegistryHarness {
    env: Env,
    client: RegistryContractClient<'static>,
    org: String,
    owner: Address,
    v1: Address,
    v2: Address,
}

fn registry_with_published_versions() -> RegistryHarness {
    let env = Env::default();
    env.mock_all_auths();
    let id = env.register_contract(None, RegistryContract);
    let client = RegistryContractClient::new(&env, &id);
    let admin = Address::generate(&env);
    client.initialize(&admin);

    let org = String::from_str(&env, "acme");
    let owner = Address::generate(&env);
    client.register_org(&admin, &org, &owner);

    let v1 = env.register_contract(None, RegistryContract);
    let v2 = env.register_contract(None, RegistryContract);
    let h1 = BytesN::from_array(&env, &[1u8; 32]);
    let h2 = BytesN::from_array(&env, &[2u8; 32]);
    client.add_approved_wasm(&admin, &ModuleKind::Wallet, &h1);
    client.add_approved_wasm(&admin, &ModuleKind::Wallet, &h2);
    client.register_version(&admin, &ModuleKind::Wallet, &1, &v1, &h1);
    client.register_version(&admin, &ModuleKind::Wallet, &2, &v2, &h2);
    client.register_module(&owner, &org, &ModuleKind::Wallet, &v1);

    RegistryHarness {
        env,
        client,
        org,
        owner,
        v1,
        v2,
    }
}

#[test]
fn registry_refuses_upgrade_from_non_owner() {
    let h = registry_with_published_versions();
    let stranger = Address::generate(&h.env);

    assert_eq!(
        h.client
            .try_upgrade_module(&stranger, &h.org, &ModuleKind::Wallet, &2),
        Err(Ok(Error::Unauthorized))
    );
    assert_eq!(
        h.client
            .try_register_module(&stranger, &h.org, &ModuleKind::Escrow, &h.v2),
        Err(Ok(Error::Unauthorized))
    );

    assert_eq!(h.client.lookup(&h.org, &ModuleKind::Wallet), h.v1);
    assert_eq!(h.client.get_module_version(&h.org, &ModuleKind::Wallet), 0);
}

#[test]
fn registry_owner_upgrade_moves_module_and_emits_event() {
    let h = registry_with_published_versions();

    assert_eq!(
        h.client
            .upgrade_module(&h.owner, &h.org, &ModuleKind::Wallet, &2),
        2
    );
    assert!(event_published(&h.env, "RegistryModuleUpgraded"));

    assert_eq!(h.client.lookup(&h.org, &ModuleKind::Wallet), h.v2);
    assert_eq!(h.client.get_module_version(&h.org, &ModuleKind::Wallet), 2);
}

// ---------------------------------------------------------------------------
// Budget consumption (#275)
// ---------------------------------------------------------------------------

fn budget_with_asset_limit(
    limit: i128,
) -> (Env, BudgetContractClient<'static>, Address, String, Address) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = START);
    let id = env.register_contract(None, BudgetContract);
    let client = BudgetContractClient::new(&env, &id);
    client.initialize(&Address::generate(&env));

    let owner = Address::generate(&env);
    let budget_id = String::from_str(&env, "agent-ops");
    let token = Address::generate(&env);
    client.allocate(&owner, &budget_id, &limit, &Period::None, &false, &0);
    client.set_budget_limit(&owner, &budget_id, &token, &limit, &0);
    (env, client, owner, budget_id, token)
}

#[test]
fn budget_accumulates_spend_and_blocks_breach() {
    let (_env, client, owner, budget_id, token) = budget_with_asset_limit(1_000);

    client.check_and_record_spend(&owner, &budget_id, &token, &400);
    client.check_and_record_spend(&owner, &budget_id, &token, &500);
    assert_eq!(client.asset_remaining(&budget_id, &token), 100);

    assert_eq!(
        client.try_check_and_record_spend(&owner, &budget_id, &token, &101),
        Err(Ok(BudgetError::BUDGET_TOTAL_EXCEEDED))
    );
    assert_eq!(client.asset_remaining(&budget_id, &token), 100);

    client.check_and_record_spend(&owner, &budget_id, &token, &100);
    assert_eq!(client.asset_remaining(&budget_id, &token), 0);
}

#[test]
fn budget_refuses_spend_aggregate_that_would_overflow() {
    let (_env, client, owner, budget_id, token) = budget_with_asset_limit(i128::MAX);

    client.check_and_record_spend(&owner, &budget_id, &token, &i128::MAX);
    assert_eq!(
        client.try_check_and_record_spend(&owner, &budget_id, &token, &1),
        Err(Ok(BudgetError::BUDGET_OVERFLOW))
    );
    assert_eq!(client.asset_remaining(&budget_id, &token), 0);
}

#[test]
fn budget_refuses_spend_from_non_owner() {
    let (env, client, _owner, budget_id, token) = budget_with_asset_limit(1_000);
    let stranger = Address::generate(&env);

    assert_eq!(
        client.try_check_and_record_spend(&stranger, &budget_id, &token, &1),
        Err(Ok(BudgetError::Unauthorized))
    );
    assert_eq!(client.asset_remaining(&budget_id, &token), 1_000);
}

// ---------------------------------------------------------------------------
// Escrow conditional release (#276)
// ---------------------------------------------------------------------------

struct EscrowHarness {
    env: Env,
    client: EscrowContractClient<'static>,
    asset: Address,
    sender: Address,
    recipient: Address,
    arbiter: Address,
}

fn escrow_harness(funded: i128) -> EscrowHarness {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = START);
    let id = env.register_contract(None, EscrowContract);
    let client = EscrowContractClient::new(&env, &id);
    let admin = Address::generate(&env);
    client.initialize(&admin);

    let asset = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();
    client.approve_token(&admin, &asset);

    let sender = Address::generate(&env);
    token::StellarAssetClient::new(&env, &asset).mint(&sender, &funded);

    EscrowHarness {
        recipient: Address::generate(&env),
        arbiter: Address::generate(&env),
        env,
        client,
        asset,
        sender,
    }
}

fn balance(h: &EscrowHarness, who: &Address) -> i128 {
    token::TokenClient::new(&h.env, &h.asset).balance(who)
}

fn create_conditional(
    h: &EscrowHarness,
    amount: i128,
    participants: &Vec<Address>,
    threshold: u32,
    deadline: u64,
) -> u64 {
    h.client
        .create_with_release_condition(&ReleaseConditionConfig {
            sender: h.sender.clone(),
            recipient: h.recipient.clone(),
            arbiter: h.arbiter.clone(),
            assets: vec![
                &h.env,
                AssetAmount {
                    asset: h.asset.clone(),
                    amount,
                },
            ],
            deadline,
            grace_period: GRACE,
            refund_window: 0,
            memo: String::from_str(&h.env, "conditional"),
            override_signers: Vec::new(&h.env),
            override_threshold: 0,
            participants: participants.clone(),
            approval_threshold: threshold,
        })
}

#[test]
fn escrow_releases_only_after_approval_threshold() {
    let h = escrow_harness(5_000);
    let buyer = Address::generate(&h.env);
    let oracle = Address::generate(&h.env);
    let participants = vec![&h.env, buyer.clone(), oracle.clone()];
    let id = create_conditional(&h, 5_000, &participants, 2, START + 10_000);
    assert!(event_published(&h.env, "EscrowCreated"));
    assert_eq!(balance(&h, &h.client.address), 5_000);

    assert_eq!(
        h.client.try_release(&h.arbiter, &id, &5_000),
        Err(Ok(Error::ThresholdNotMet))
    );

    assert_eq!(h.client.approve_release(&buyer, &id), 1);
    assert_eq!(
        h.client.try_approve_release(&buyer, &id),
        Err(Ok(Error::AlreadySigned))
    );
    assert_eq!(
        h.client.try_release(&h.arbiter, &id, &5_000),
        Err(Ok(Error::ThresholdNotMet))
    );

    let outsider = Address::generate(&h.env);
    assert_eq!(
        h.client.try_approve_release(&outsider, &id),
        Err(Ok(Error::NotASigner))
    );

    assert_eq!(h.client.approve_release(&oracle, &id), 2);
    assert_eq!(
        h.client.try_release(&outsider, &id, &5_000),
        Err(Ok(Error::Unauthorized))
    );

    h.client.release(&h.arbiter, &id, &5_000);
    assert!(event_published(&h.env, "EscrowReleased"));
    assert_eq!(h.client.get(&id).state, EscrowState::Released);
    assert_eq!(balance(&h, &h.recipient), 5_000);
    assert_eq!(balance(&h, &h.client.address), 0);

    assert_eq!(
        h.client.try_release(&h.arbiter, &id, &5_000),
        Err(Ok(Error::InvalidState))
    );
}

#[test]
fn escrow_refunds_sender_when_condition_never_met() {
    let h = escrow_harness(3_000);
    let participants = vec![&h.env, Address::generate(&h.env)];
    let deadline = START + 500;
    let id = create_conditional(&h, 3_000, &participants, 1, deadline);

    assert_eq!(
        h.client.try_refund(&h.sender, &id),
        Err(Ok(Error::TimeLockActive))
    );

    h.env.ledger().with_mut(|l| l.timestamp = deadline + GRACE);
    assert_eq!(
        h.client.try_refund(&h.recipient, &id),
        Err(Ok(Error::Unauthorized))
    );

    h.client.refund(&h.sender, &id);
    assert!(event_published(&h.env, "EscrowRefunded"));
    assert_eq!(h.client.get(&id).state, EscrowState::Refunded);
    assert_eq!(balance(&h, &h.sender), 3_000);
    assert_eq!(balance(&h, &h.client.address), 0);

    assert_eq!(
        h.client.try_release(&h.arbiter, &id, &3_000),
        Err(Ok(Error::InvalidState))
    );
}
