#![no_std]
#![allow(clippy::too_many_arguments)]
//! # astroid-shared
//!
//! Common building blocks shared by every Astroid Soroban contract. Keeping
//! these in one crate guarantees deterministic error codes, a single event
//! schema and identical, overflow-safe math across the whole protocol.
//!
//! Modules:
//! - [`errors`]     — the canonical `#[contracterror]` code table.
//! - [`events`]     — helpers that publish the standardized cross-cutting events
//!   the Astroid backend subscribes to.
//! - [`types`]      — `#[contracttype]` values reused by multiple contracts.
//! - [`math`]       — checked `i128`/`u128`/`u64` arithmetic, balance validation
//!   and batch allowance verification (`SafeAdd`/`SafeSub`/`SafeMul`/`SafeDiv`,
//!   `validate_sufficient_balance`, `SafeBalance`, `verify_batch_allowance`,
//!   `checked_batch_allowance`, `checked_batch_calculation`; never wraps,
//!   returns deterministic [`Error`]s).
//! - [`token`]      — overflow-safe `token::TokenClient` transfer wrappers that
//!   return deterministic [`Error`]s instead of trapping.
//! - [`balance`]    — multi-currency balance accounting helpers for SAC/XLM:
//!   `BalanceEntry`, `Map<Address,i128>` checked credit/debit/query, Vec
//!   deduplication and ledger reconciliation.
//! - [`validation`] — small guard helpers (positive amounts, time windows, ...).
//! - [`auth`]        — multi-signature weight aggregation and threshold
//!   verification shared by the multisig and proposal contracts.
//! - [`constants`] — protocol-wide constants (time units, storage TTLs, limits).

pub mod auth;
pub mod balance;
pub mod constants;
pub mod errors;
pub mod events;
pub mod math;
pub mod telemetry;
pub mod token;
pub mod types;
pub mod validation;

pub use errors::{AstroidError, ContractError, Error};
pub use math::{
    checked_add, checked_add_u128, checked_add_u64, checked_div, checked_div_u128, checked_div_u64,
    checked_mul, checked_mul_u128, checked_mul_u64, checked_sub, checked_sub_u128, checked_sub_u64,
};

#[cfg(test)]
mod test;

/// Ensure a condition is true, returning an Error early if not.
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $err:expr) => {
        if !($cond) {
            return Err($err);
        }
    };
    ($cond:expr, $err:expr, $msg:expr) => {
        if !($cond) {
            // in a real environment we'd log the message
            return Err($err);
        }
    };
}
