//! Cross-contract checks for the registry address validation and the multisig
//! signer-churn fix, run against the fully wired eight-contract deployment
//! from [`crate::e2e_agent_spending`].

use crate::e2e_agent_spending::{setup, string, ORG};
use astroid_multisig::MultiSigContractClient;
use astroid_registry::RegistryRole;
use astroid_shared::errors::Error;
use astroid_shared::types::ModuleKind;
use soroban_sdk::{symbol_short, Address, Bytes, String};

const ZERO_ACCOUNT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
const ZERO_CONTRACT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";

fn addr(h: &crate::e2e_agent_spending::Harness, strkey: &str) -> Address {
    Address::from_string(&String::from_str(&h.env, strkey))
}

#[test]
fn registry_refuses_zero_addresses_without_disturbing_the_wiring() {
    let h = setup();
    let org = string(&h, ORG);
    let zero_account = addr(&h, ZERO_ACCOUNT);
    let zero_contract = addr(&h, ZERO_CONTRACT);

    assert_eq!(
        h.registry
            .try_register_org(&h.admin, &string(&h, "ghost"), &zero_account),
        Err(Ok(Error::InvalidAddress))
    );
    assert_eq!(
        h.registry
            .try_set_org_owner(&h.org_owner, &org, &zero_contract),
        Err(Ok(Error::InvalidAddress))
    );
    assert_eq!(
        h.registry.try_grant_role(
            &h.org_owner,
            &org,
            &zero_account,
            &RegistryRole::PolicyManager
        ),
        Err(Ok(Error::InvalidAddress))
    );

    assert!(h.registry.verify_owner(&org, &h.org_owner));
    assert_eq!(
        h.registry.lookup(&org, &ModuleKind::Wallet),
        h.wallet.address
    );
    assert_eq!(
        h.registry.lookup(&org, &ModuleKind::Policy),
        h.policy.address
    );
}

#[test]
fn multisig_signer_churn_does_not_replay_old_approvals() {
    let h = setup();
    let multisig = MultiSigContractClient::new(&h.env, &h.multisig);

    let id = multisig.propose(
        &h.admin,
        &symbol_short!("payment"),
        &Bytes::from_slice(&h.env, b"payout"),
        &0,
    );
    assert_eq!(multisig.approve(&h.agent, &id), 2);

    multisig.remove_signer(&h.admin, &h.agent);
    multisig.add_signer(&h.admin, &h.agent, &1);

    assert_eq!(
        multisig.try_execute(&h.admin, &id),
        Err(Ok(Error::InsufficientWeight))
    );
    assert_eq!(multisig.approve(&h.agent, &id), 2);
    multisig.execute(&h.admin, &id);
    assert!(multisig.get_proposal(&id).executed);
}
