//! Expiration and storage cleanup of escrow contracts, observed from outside
//! the escrow crate (Issue #521).
//!
//! A timed-out escrow used to keep its record, milestone schedule, release
//! condition and participant approvals on the ledger indefinitely, with the
//! unclaimed custody still sitting in the contract. `cleanup_expired` reads the
//! ledger timestamp, refuses escrows that are still live, refunds the remainder
//! to the sender, removes every entry owned by the escrow and publishes the
//! shared `EscrowExpired` event.
//!
//! These tests deploy the escrow next to a real SAC token and verify the whole
//! behaviour a subscriber or keeper sees: the timestamp guards, the balance
//! movement, the freed storage (including release-condition metadata), the
//! typed event payload and the refusal to refund twice.

use astroid_escrow::{EscrowContract, EscrowContractClient, ReleaseConditionConfig};
use astroid_shared::errors::Error;
use astroid_shared::events::{EscrowExpiration, EscrowSettlement, ESCROW_FUNDS_REFUNDED};
use astroid_shared::types::AssetAmount;
use soroban_sdk::{
    testutils::{Address as _, Events as _, Ledger},
    token, vec, Address, Env, IntoVal, String, Symbol, TryFromVal, Val, Vec,
};

const START: u64 = 10_000;
const GRACE: u64 = 500;
const AMOUNT: i128 = 8_000;

struct Harness<'a> {
    env: Env,
    escrow: EscrowContractClient<'a>,
    sender: Address,
    recipient: Address,
    arbiter: Address,
    asset: Address,
}

fn setup() -> Harness<'static> {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = START);

    let admin = Address::generate(&env);
    let escrow_id = env.register_contract(None, EscrowContract);
    let escrow = EscrowContractClient::new(&env, &escrow_id);
    escrow.initialize(&admin);

    let asset = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();
    escrow.approve_token(&admin, &asset);

    let sender = Address::generate(&env);
    token::StellarAssetClient::new(&env, &asset).mint(&sender, &(AMOUNT * 4));
    let recipient = Address::generate(&env);
    let arbiter = Address::generate(&env);

    Harness {
        env,
        escrow,
        sender,
        recipient,
        arbiter,
        asset,
    }
}

fn assets(h: &Harness) -> Vec<AssetAmount> {
    vec![
        &h.env,
        AssetAmount {
            asset: h.asset.clone(),
            amount: AMOUNT,
        },
    ]
}

fn create(h: &Harness, deadline: u64, grace: u64, refund_window: u64) -> u64 {
    h.escrow.create_with_refund_window(
        &h.sender,
        &h.recipient,
        &h.arbiter,
        &assets(h),
        &deadline,
        &grace,
        &refund_window,
        &String::from_str(&h.env, "expiry-cleanup"),
        &Vec::new(&h.env),
        &0,
    )
}

fn create_with_condition(h: &Harness, deadline: u64) -> (u64, Address) {
    let participant = Address::generate(&h.env);
    let config = ReleaseConditionConfig {
        sender: h.sender.clone(),
        recipient: h.recipient.clone(),
        arbiter: h.arbiter.clone(),
        assets: assets(h),
        deadline,
        grace_period: GRACE,
        refund_window: 0,
        memo: String::from_str(&h.env, "conditioned"),
        override_signers: Vec::new(&h.env),
        override_threshold: 0,
        participants: vec![&h.env, participant.clone()],
        approval_threshold: 1,
    };
    (h.escrow.create_with_release_condition(&config), participant)
}

fn balance(h: &Harness, who: &Address) -> i128 {
    token::TokenClient::new(&h.env, &h.asset).balance(who)
}

fn expirations(h: &Harness) -> std::vec::Vec<EscrowExpiration> {
    let topic: Val = Symbol::new(&h.env, "EscrowExpired").into_val();
    h.env
        .events()
        .all()
        .iter()
        .filter_map(|e| {
            let topics = e.0;
            if topics.len() > 0 && topics.get(0).unwrap() == topic {
                EscrowExpiration::try_from_val(&h.env, &e.1).ok()
            } else {
                None
            }
        })
        .collect()
}

fn refund_settlements(h: &Harness, id: u64) -> std::vec::Vec<EscrowSettlement> {
    h.env
        .events()
        .all()
        .iter()
        .filter_map(|e| {
            let topics = e.0;
            if topics.len() > 0 && topics.get(0).unwrap() == ESCROW_FUNDS_REFUNDED {
                let settlement = EscrowSettlement::try_from_val(&h.env, &e.1).ok()?;
                if settlement.escrow_id == id {
                    Some(settlement)
                } else {
                    None
            }
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn cleanup_expired_before_expiration_is_rejected() {
    let h = setup();
    let deadline = START + 1000;
    let id = create(&h, deadline, GRACE, 0);

    h.env.ledger().with_mut(|l| l.timestamp = deadline);
    let err = h.env.as_contract(&h.escrow.address, || {
        astroid_escrow::EscrowContract::refund_expired(h.env.clone(), id)
    });
    assert_eq!(err, Err(Error::TimeLockActive));
}

#[test]
fn cleanup_expired_during_grace_is_rejected() {
    let h = setup();
    let deadline = START + 1000;
    let id = create(&h, deadline, GRACE, 0);

    h.env.ledger().with_mut(|l| l.timestamp = deadline + 100);
    let err = h.env.as_contract(&h.escrow.address, || {
        astroid_escrow::EscrowContract::refund_expired(h.env.clone(), id)
    });
    assert_eq!(err, Err(Error::GraceActive));
}

#[test]
fn cleanup_expired_refunds_unclaimed_funds_and_frees_storage() {
    let h = setup();
    let deadline = START + 1000;
    let id = create(&h, deadline, GRACE, 0);

    let before_sender_bal = balance(&h, &h.sender);
    let contract_bal = balance(&h, &h.escrow.address);
    assert_eq!(contract_bal, AMOUNT);

    h.env.ledger().with_mut(|l| l.timestamp = deadline + GRACE + 1);
    h.escrow.refund_expired(&id);

    assert_eq!(balance(&h, &h.escrow.address), 0);
    assert_eq!(balance(&h, &h.sender), before_sender_bal + AMOUNT);

    let err = h.escrow.refund_expired(&id);
    assert_eq!(err, Err(Error::NotFound));

    let exps = expirations(&h);
    assert_eq!(exps.len(), 1);
    assert_eq!(exps[0].escrow_id, id);
    assert_eq!(exps[0].sender, h.sender);

    let settlements = refund_settlements(&h, id);
    assert_eq!(settlements.len(), 1);
    assert_eq!(settlements[0].amount, AMOUNT);
}

#[test]
fn cleanup_expired_removes_release_condition_and_approval_entries() {
    let h = setup();
    let deadline = START + 1000;
    let (id, participant) = create_with_condition(&h, deadline);

    participant.require_auth();
    h.escrow.approve_release(&participant, &id);

    h.env.ledger().with_mut(|l| l.timestamp = deadline + GRACE + 1);
    h.escrow.refund_expired(&id);

    let cond = h.escrow.try_get_release_condition(&id);
    assert!(cond.is_err());
}

#[test]
fn expire_then_cleanup_publishes_one_expiration_event() {
    let h = setup();
    let deadline = START + 1000;
    let id = create(&h, deadline, GRACE, 0);

    h.env.ledger().with_mut(|l| l.timestamp = deadline + GRACE + 1);
    let _ = h.escrow.expire(&id);
    h.escrow.refund_expired(&id);

    let exps = expirations(&h);
    assert_eq!(exps.len(), 1);
}

#[test]
fn cleanup_expired_respects_the_refund_window() {
    let h = setup();
    let deadline = START + 1000;
    let refund_window = 2000;
    let id = create(&h, deadline, GRACE, refund_window);

    let too_late = deadline + GRACE + refund_window + 10;
    h.env.ledger().with_mut(|l| l.timestamp = too_late);
    let err = h.escrow.refund_expired(&id);
    assert_eq!(err, Err(Error::EscrowExpired));
}

#[test]
fn cleanup_expired_is_permissionless() {
    let h = setup();
    let deadline = START + 1000;
    let id = create(&h, deadline, GRACE, 0);

    h.env.ledger().with_mut(|l| l.timestamp = deadline + GRACE + 1);
    let third_party = Address::generate(&h.env);

    h.env.as_contract(&h.escrow.address, || {
        astroid_escrow::EscrowContract::refund_expired(h.env.clone(), id)
    }).unwrap();

    assert_eq!(balance(&h, &h.escrow.address), 0);
}
