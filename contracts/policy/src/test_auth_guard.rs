//! Auth guard verification for the policy contract's mutating entrypoints
//! (Issue #667).
//!
//! Every mutator is routed through `PolicyContract::require_policy_owner`,
//! which first demands the caller's signature (`require_auth`) and then checks
//! the caller against the policy's recorded owner. These tests drive a
//! non-owner (who signs validly for itself) at each mutator and assert the
//! refusal is the shared [`Error::PolicyUnauthorizedSigner`] code and that no
//! state changed, so a new mutator that forgets the guard fails a test here
//! instead of shipping unprotected.

use astroid_shared::errors::Error;
use soroban_sdk::{testutils::Address as _, Address, BytesN, Env, String};

use crate::{
    PolicyCombinationStrategy, PolicyContract, PolicyContractClient, RuleNode, RuleOp, RuleTree,
};

const PID: &str = "guarded";

struct Fixture<'a> {
    env: Env,
    policy: PolicyContractClient<'a>,
    owner: Address,
    stranger: Address,
    other: Address,
}

impl<'a> Fixture<'a> {
    fn id(&self) -> String {
        String::from_str(&self.env, PID)
    }

    fn tree(&self) -> RuleTree {
        let mut tree = soroban_sdk::Vec::new(&self.env);
        tree.push_back(RuleNode {
            op: RuleOp::MaxAmount,
            value_i128: 100,
            value_address: Address::generate(&self.env),
            children_start: 0,
            children_end: 0,
        });
        tree
    }
}

fn setup<'a>() -> Fixture<'a> {
    let env = Env::default();
    // Signatures are valid for every account: the refusal under test must come
    // from the owner check, not from a missing signature.
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let stranger = Address::generate(&env);
    let other = Address::generate(&env);
    let id = env.register_contract(None, PolicyContract);
    let policy = PolicyContractClient::new(&env, &id);
    policy.initialize();
    policy.register_policy(
        &owner,
        &String::from_str(&env, PID),
        &BytesN::from_array(&env, &[7u8; 32]),
        &1_000_000,
        &None,
        &None,
        &0,
        &None,
    );
    Fixture {
        env,
        policy,
        owner,
        stranger,
        other,
    }
}

const DENIED: Result<(), Error> = Err(Error::PolicyUnauthorizedSigner);

/// Collapse a generated `try_*` result onto the shared error, panicking on any
/// host-level failure so a wrong *kind* of refusal is not mistaken for a pass.
fn refusal<T: core::fmt::Debug, C: core::fmt::Debug>(
    result: Result<Result<T, C>, Result<Error, soroban_sdk::InvokeError>>,
) -> Result<(), Error> {
    match result {
        Err(Ok(e)) => Err(e),
        other => panic!("expected a contract error, got {:?}", other),
    }
}

#[test]
fn every_policy_mutator_refuses_a_non_owner() {
    let f = setup();
    let p = &f.policy;
    let s = &f.stranger;
    let id = f.id();
    let a = &f.other;
    let cat = String::from_str(&f.env, "cat");

    let results = [
        refusal(p.try_rotate_policy(s, &id, &BytesN::from_array(&f.env, &[1u8; 32]), &5)),
        refusal(p.try_set_enabled(s, &id, &false)),
        refusal(p.try_set_rule_combination_strategy(s, &id, &PolicyCombinationStrategy::Any)),
        refusal(p.try_set_transfer_window(s, &id, &0, &10, &1)),
        refusal(p.try_set_velocity_limit(s, &id, a, &60, &100)),
        refusal(p.try_record_velocity_spend(s, &id, a, &1)),
        refusal(p.try_add_asset_to_whitelist(s, &id, a)),
        refusal(p.try_remove_asset_from_whitelist(s, &id, a)),
        refusal(p.try_add_asset_blacklist(s, &id, a)),
        refusal(p.try_remove_asset_blacklist(s, &id, a)),
        refusal(p.try_set_asset_whitelist_enabled(s, &id, &true)),
        refusal(p.try_add_blacklist(s, &id, a)),
        refusal(p.try_remove_blacklist(s, &id, a)),
        refusal(p.try_add_merchant_blacklist(s, &id, a)),
        refusal(p.try_remove_merchant_blacklist(s, &id, a)),
        refusal(p.try_add_category_blacklist(s, &id, &cat)),
        refusal(p.try_remove_category_blacklist(s, &id, &cat)),
        refusal(p.try_add_to_blocklist(s, &id, a)),
        refusal(p.try_remove_from_blocklist(s, &id, a)),
        refusal(p.try_set_recipient_whitelist_enabled(s, &id, &true)),
        refusal(p.try_add_recipient_to_whitelist(s, &id, a)),
        refusal(p.try_remove_recipient_from_whitelist(s, &id, a)),
        refusal(p.try_set_allowance(s, &id, a, &100, &0)),
        refusal(p.try_remove_allowance(s, &id, a)),
        refusal(p.try_set_agent_spend_limit(s, &id, a, &10, &100)),
        refusal(p.try_remove_agent_spend_limit(s, &id, a)),
        refusal(p.try_set_composite_rule(s, &id, &f.tree())),
        refusal(p.try_clear_composite_rule(s, &id)),
        refusal(p.try_add_policy_rule(s, &id, &f.tree())),
        refusal(p.try_clear_policy_rules(s, &id)),
    ];

    for (i, result) in results.iter().enumerate() {
        assert_eq!(*result, DENIED, "mutator #{i} accepted a non-owner");
    }
}

#[test]
fn refused_mutators_leave_policy_state_untouched() {
    let f = setup();
    let before = f.policy.get(&f.id());

    let _ = f.policy.try_rotate_policy(
        &f.stranger,
        &f.id(),
        &BytesN::from_array(&f.env, &[9u8; 32]),
        &1,
    );
    let _ = f.policy.try_set_enabled(&f.stranger, &f.id(), &false);
    let _ = f
        .policy
        .try_set_transfer_window(&f.stranger, &f.id(), &1, &2, &3);

    assert_eq!(f.policy.get(&f.id()), before);
}

#[test]
fn recording_velocity_spend_is_owner_only_and_does_not_burn_headroom() {
    let f = setup();
    f.policy
        .set_velocity_limit(&f.owner, &f.id(), &f.other, &3_600, &100);

    // A stranger's validly signed call must not consume the agent's headroom.
    assert_eq!(
        refusal(
            f.policy
                .try_record_velocity_spend(&f.stranger, &f.id(), &f.other, &100)
        ),
        DENIED
    );
    // The full limit is therefore still available to the owner.
    f.policy
        .record_velocity_spend(&f.owner, &f.id(), &f.other, &100);
}

#[test]
fn owner_still_passes_every_guard() {
    let f = setup();
    let p = &f.policy;
    let id = f.id();

    p.set_enabled(&f.owner, &id, &false);
    p.set_enabled(&f.owner, &id, &true);
    p.add_blacklist(&f.owner, &id, &f.other);
    p.remove_blacklist(&f.owner, &id, &f.other);
    p.set_agent_spend_limit(&f.owner, &id, &f.other, &10, &100);
    p.remove_agent_spend_limit(&f.owner, &id, &f.other);
}

#[test]
fn unknown_policy_is_not_found_rather_than_unauthorized() {
    let f = setup();
    let missing = String::from_str(&f.env, "missing");
    assert_eq!(
        refusal(f.policy.try_set_enabled(&f.stranger, &missing, &true)),
        Err(Error::NotFound)
    );
}

/// Issue #639: the owner check now hands its loaded policy to the mutator
/// instead of the mutator re-reading it. Each edit must still land on the
/// stored record, and must change only the field it owns.
#[test]
fn owner_edits_persist_and_touch_only_their_own_field() {
    let f = setup();
    let p = &f.policy;
    let id = f.id();
    let base = p.get(&id);

    p.set_enabled(&f.owner, &id, &false);
    let after = p.get(&id);
    assert!(!after.enabled);
    assert_eq!(after.max_amount, base.max_amount);
    assert_eq!(after.config_hash, base.config_hash);

    let hash = BytesN::from_array(&f.env, &[5u8; 32]);
    p.rotate_policy(&f.owner, &id, &hash, &42);
    let after = p.get(&id);
    assert_eq!(after.config_hash, hash);
    assert_eq!(after.max_amount, 42);
    assert!(!after.enabled, "rotation must not undo an earlier disable");

    p.set_rule_combination_strategy(&f.owner, &id, &PolicyCombinationStrategy::Any);
    let after = p.get(&id);
    assert_eq!(
        after.rule_combination_strategy,
        PolicyCombinationStrategy::Any
    );
    assert_eq!(after.max_amount, 42);

    p.set_transfer_window(&f.owner, &id, &10, &20, &100);
    let after = p.get(&id);
    assert_eq!(
        (
            after.window_start_time,
            after.window_end_time,
            after.window_days
        ),
        (10, 20, 100)
    );
    assert_eq!(
        after.rule_combination_strategy,
        PolicyCombinationStrategy::Any
    );
    assert_eq!(after.config_hash, hash);
    assert_eq!(after.owner, f.owner);
}
