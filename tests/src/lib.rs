//! End-to-end integration tests for the Astroid contract workspace.
//!
//! Each test deploys all eight workspace contracts into a single mock Soroban
//! [`Env`] in dependency order and drives the full agent spending lifecycle
//! across them:
//!
//! ```text
//! registry → treasury → budget → policy → wallet → escrow
//! ```
//!
//! The harness deploys every contract with [`Env::register_contract`], links
//! the org's modules through the registry, mints a real SAC token, and funds
//! the treasury so the flow moves real value from deposit to escrow custody.

#[cfg(test)]
pub mod agent_spending_lifecycle;
#[cfg(test)]
pub mod agent_workflow_e2e;
#[cfg(test)]
pub mod e2e_agent_spending;
#[cfg(test)]
pub mod error_codes;
#[cfg(test)]
pub mod error_propagation;
#[cfg(test)]
pub mod escrow_cleanup;
#[cfg(test)]
pub mod escrow_integration;
#[cfg(test)]
pub mod escrow_lifecycle;
#[cfg(test)]
pub mod gated_fund_flows;
#[cfg(test)]
pub mod guarded_value_paths;
#[cfg(test)]
pub mod interface_compliance;
#[cfg(test)]
pub mod multisig_integration;
#[cfg(test)]
pub mod multisig_proposal_flow;
#[cfg(test)]
pub mod policy_composition;
#[cfg(test)]
pub mod policy_enforcement;
#[cfg(test)]
pub mod policy_test;
#[cfg(test)]
pub mod policy_workflow;
#[cfg(test)]
pub mod proposal_integration;
#[cfg(test)]
pub mod proposal_policy_validation;
#[cfg(test)]
pub mod proposal_timelock;
#[cfg(test)]
pub mod proposal_to_wallet_execution;
#[cfg(test)]
pub mod protocol_hardening;
#[cfg(test)]
pub mod registry_batch;
#[cfg(test)]
pub mod registry_upgrade;
#[cfg(test)]
pub mod registry_wallet_treasury;
#[cfg(test)]
pub mod treasury_transfer_auth;
#[cfg(test)]
pub mod treasury_withdrawal_time_lock;
#[cfg(test)]
pub mod upgrade_validation;
#[cfg(test)]
pub mod wallet_policy_enforcement_flow;
#[cfg(test)]
pub mod wallet_policy_violation_events;
#[cfg(test)]
pub mod wallet_registry_upgrade;
#[cfg(test)]
pub mod wallet_velocity_guardrail;
