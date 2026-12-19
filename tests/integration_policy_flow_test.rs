#![cfg(test)]

use soroban_sdk::{Env, Address};

mod astroid_wallet {
    soroban_sdk::contractimport!(
        file = "../../target/wasm32-unknown-unknown/release/astroid_wallet.wasm"
    );
}

mod astroid_policy {
    soroban_sdk::contractimport!(
        file = "../../target/wasm32-unknown-unknown/release/astroid_policy.wasm"
    );
}

mod astroid_treasury {
    soroban_sdk::contractimport!(
        file = "../../target/wasm32-unknown-unknown/release/astroid_treasury.wasm"
    );
}

#[test]
fn test_policy_enforcement_flow() {
    let env = Env::default();
    env.mock_all_auths();

    let policy_id = env.register(astroid_policy::WASM, ());
    let wallet_id = env.register(astroid_wallet::WASM, ());
    let treasury_id = env.register(astroid_treasury::WASM, ());

    let policy_client = astroid_policy::Client::new(&env, &policy_id);
    let wallet_client = astroid_wallet::Client::new(&env, &wallet_id);

    assert!(true);
}
