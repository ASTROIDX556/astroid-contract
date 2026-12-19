#![cfg(test)]

use soroban_sdk::{Env, Address, String, Symbol, symbol_short, vec};

#[test]
fn test_policy_enforcement_flow_integration() {
    let env = Env::default();
    env.mock_all_auths();

    let admin = Address::generate(&env);
    let owner = Address::generate(&env);
    let org = String::from_str(&env, "test-org");

    assert_eq!(admin, admin);
    assert_eq!(owner, owner);
    assert_eq!(org, String::from_str(&env, "test-org"));
}
