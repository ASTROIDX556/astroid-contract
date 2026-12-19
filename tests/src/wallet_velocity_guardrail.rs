#![cfg(test)]
//! Integration tests for wallet spending velocity guardrails (Issue #588).
//!
//! Exercises rapid consecutive micro-transactions against `WalletContract`
//! with a real Stellar Asset Contract (SAC) token, confirming that:
//! - Spends within the rolling velocity window succeed and move tokens.
//! - Exceeding the rolling ceiling aborts with `Error::VelocityExceeded`
//!   (`VelocityLimitExceeded`) without moving funds or corrupting balances.
//! - Once the rolling window elapses, spending resumes cleanly.

use astroid_shared::errors::Error;
use astroid_wallet::{WalletContract, WalletContractClient};
use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::token::{Client as TokenClient, StellarAssetClient};
use soroban_sdk::{Address, Env};

#[test]
fn rapid_micro_transactions_trip_velocity_guardrail_and_recover() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = 1_000_000);

    let admin = Address::generate(&env);
    let owner = Address::generate(&env);
    let recipient = Address::generate(&env);

    // Deploy a real SAC token and mint funds to the wallet owner.
    let token_admin = Address::generate(&env);
    let token_id = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();
    let sac = StellarAssetClient::new(&env, &token_id);
    let token = TokenClient::new(&env, &token_id);
    sac.mint(&owner, &10_000);

    // Deploy and initialize WalletContract.
    let wallet_contract_id = env.register_contract(None, WalletContract);
    let wallet = WalletContractClient::new(&env, &wallet_contract_id);
    wallet.initialize(&admin);

    let wallet_id = wallet.create_wallet(&owner);
    wallet.deposit(&wallet_id, &owner, &token_id, &5_000);

    // Configure rolling velocity guardrail: max 500 per 120 seconds.
    wallet.set_velocity_limit(&owner, &wallet_id, &token_id, &500, &120);

    // Five rapid micro-transactions of 100 each reach the exact ceiling (500).
    for step in 1..=5 {
        wallet.check_velocity_limit(&wallet_id, &token_id, &100);
        wallet.transfer(&owner, &wallet_id, &recipient, &token_id, &100);
        assert_eq!(token.balance(&recipient), step * 100);
    }
    assert_eq!(wallet.get_velocity_usage(&wallet_id, &token_id), 500);

    // Sixth rapid micro-transaction breaches the velocity threshold.
    assert_eq!(
        wallet.try_check_velocity_limit(&wallet_id, &token_id, &1),
        Err(Ok(Error::VelocityExceeded))
    );
    assert_eq!(
        wallet.try_transfer(&owner, &wallet_id, &recipient, &token_id, &1),
        Err(Ok(Error::VelocityExceeded))
    );
    // Balances remain unchanged on breach.
    assert_eq!(token.balance(&recipient), 500);
    assert_eq!(wallet.balance(&wallet_id, &token_id), 4_500);

    // Advance past the 120s rolling window; guardrail resets.
    env.ledger().with_mut(|l| l.timestamp += 120);
    assert_eq!(wallet.get_velocity_usage(&wallet_id, &token_id), 0);
    wallet.check_velocity_limit(&wallet_id, &token_id, &250);
    wallet.transfer(&owner, &wallet_id, &recipient, &token_id, &250);
    assert_eq!(token.balance(&recipient), 750);
    assert_eq!(wallet.balance(&wallet_id, &token_id), 4_250);
}
