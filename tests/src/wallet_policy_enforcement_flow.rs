//! End-to-end wallet -> policy enforcement flow (Issue #658).
//!
//! Deploys the real registry, policy and wallet contracts and drives an agent
//! transfer through the wallet: a spend within the policy cap moves funds, a
//! spend over the cap is refused with `PolicyDenied` and moves nothing.

use astroid_policy::{PolicyContract, PolicyContractClient};
use astroid_registry::{RegistryContract, RegistryContractClient};
use astroid_shared::errors::Error;
use astroid_shared::types::ModuleKind;
use astroid_wallet::access::Role;
use astroid_wallet::{WalletContract, WalletContractClient};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{token, Address, BytesN, Env, String};

const ORG: &str = "acme";
const POLICY_ID: &str = "enforce";
const CAP: i128 = 10_000;

#[test]
fn wallet_enforces_the_policy_cap_on_agent_transfers() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let org_owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let org = String::from_str(&env, ORG);

    let registry_id = env.register_contract(None, RegistryContract);
    let registry = RegistryContractClient::new(&env, &registry_id);
    registry.initialize(&admin);
    registry.register_org(&admin, &org, &org_owner);

    let policy_addr = env.register_contract(None, PolicyContract);
    let wallet_addr = env.register_contract(None, WalletContract);
    registry.register_module(&org_owner, &org, &ModuleKind::Policy, &policy_addr);
    registry.register_module(&org_owner, &org, &ModuleKind::Wallet, &wallet_addr);

    let policy = PolicyContractClient::new(&env, &registry.lookup(&org, &ModuleKind::Policy));
    let wallet = WalletContractClient::new(&env, &registry.lookup(&org, &ModuleKind::Wallet));
    policy.initialize();
    wallet.initialize(&admin);
    wallet.set_policy(&admin, &policy.address);

    let token_admin = Address::generate(&env);
    let asset = env
        .register_stellar_asset_contract_v2(token_admin)
        .address();
    policy.register_policy(
        &admin,
        &String::from_str(&env, POLICY_ID),
        &BytesN::from_array(&env, &[7u8; 32]),
        &CAP,
        &None,
        &Some(asset.clone()),
        &0u64,
        &None,
    );

    let wallet_id = wallet.create_wallet(&org_owner);
    wallet.grant_role(&org_owner, &wallet_id, &agent, &Role::Agent);
    token::StellarAssetClient::new(&env, &asset).mint(&org_owner, &(CAP * 4));
    wallet.deposit(&wallet_id, &org_owner, &asset, &(CAP * 4));

    let merchant_balance = || token::TokenClient::new(&env, &asset).balance(&merchant);

    // Within the cap: the transfer succeeds and funds move.
    wallet.transfer(&agent, &wallet_id, &merchant, &asset, &CAP);
    assert_eq!(merchant_balance(), CAP);
    assert_eq!(wallet.balance(&wallet_id, &asset), CAP * 3);

    // Over the cap: refused by the policy, nothing moves.
    let res = wallet.try_transfer(&agent, &wallet_id, &merchant, &asset, &(CAP + 1));
    assert_eq!(res, Err(Ok(Error::PolicyDenied)));
    assert_eq!(merchant_balance(), CAP);
    assert_eq!(wallet.balance(&wallet_id, &asset), CAP * 3);
}
