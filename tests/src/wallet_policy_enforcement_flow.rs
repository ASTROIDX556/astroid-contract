use astroid_policy::PolicyContractClient;
use astroid_treasury::TreasuryContractClient;
use astroid_wallet::WalletContractClient;
use soroban_sdk::{token, Address, Env, IntoVal, Symbol};

#[test]
fn test_wallet_to_policy_enforcement_flow() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let agent = Address::generate(&env);

    // Deploy Token
    let token_admin = Address::generate(&env);
    let token_contract = env.register_stellar_asset_contract(token_admin.clone());
    let token_client = token::Client::new(&env, &token_contract);

    // Deploy Treasury
    let treasury_id = env.register_contract(None, astroid_treasury::TreasuryContract);
    let treasury_client = TreasuryContractClient::new(&env, &treasury_id);
    treasury_client.initialize(&admin, &token_contract);

    // Deploy Policy
    let policy_id = env.register_contract(None, astroid_policy::PolicyContract);
    let policy_client = PolicyContractClient::new(&env, &policy_id);
    policy_client.initialize();

    // Deploy Wallet
    let wallet_id = env.register_contract(None, astroid_wallet::WalletContract);
    let wallet_client = WalletContractClient::new(&env, &wallet_id);
    wallet_client.initialize(&admin);

    // Fund Treasury
    token_client.mint(&admin, &1_000_000_000i128);
    token_client.transfer(&admin, &treasury_id, &500_000_000i128);

    // Successful spend within policy limit
    let recipient = Address::generate(&env);
    let spend_amount = 50_000_000i128;
    wallet_client.execute_spend(&agent, &recipient, &token_contract, &spend_amount);
    assert_eq!(token_client.balance(&recipient), spend_amount);

    // Exceed policy limit -> should result in POLICY_DENIED or error
    let excessive_amount = 200_000_000i128;
    let res = env.try_invoke_contract::<(), soroban_sdk::Error>(
        &wallet_id,
        &Symbol::new(&env, "execute_spend"),
        (&agent, &recipient, &token_contract, &excessive_amount).into_val(&env),
    );
    assert!(res.is_err());
}
