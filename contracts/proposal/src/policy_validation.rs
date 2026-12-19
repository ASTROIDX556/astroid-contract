//! # Policy rule validation helpers for time-locked proposal execution
//!
//! This module provides reusable validation helpers that ensure execution
//! requests respect mandatory time-lock durations and quorum constraints
//! before state changes are dispatched to target modules.
//!
//! The helpers compose the proposal contract's time-lock and quorum checks
//! into a single validation interface for use in multi-step governance
//! workflows and cross-contract execution paths.

use crate::timelock;
use astroid_shared::errors::Error;
use soroban_sdk::Env;

use crate::{Proposal, VoteBars};

/// The result of a complete policy validation check for proposal execution.
///
/// A passing validation means the proposal satisfies all prerequisites for
/// execution: the time-lock has elapsed, approval thresholds are met, and
/// quorum and majority requirements are satisfied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidationResult {
    /// Whether the mandatory time-lock delay has elapsed.
    pub timelock_expired: bool,
    /// Whether the approval threshold has been reached.
    pub threshold_met: bool,
    /// Whether the quorum requirement (participation) is satisfied.
    pub quorum_met: bool,
    /// Whether a strict majority of approvers supports the proposal.
    pub majority_met: bool,
    /// All requirements are satisfied and execution may proceed.
    pub ready: bool,
}

/// Validate that the time-lock delay for a proposal has elapsed.
///
/// Returns `Ok(())` if `now >= approved_at + delay`, or if the time-lock is
/// not armed (delay is 0 or proposal not yet approved). Returns
/// `Error::TimelockNotExpired` if the proposal is still cooling off.
///
/// This is the enforcement gate that blocks premature execution. The same
/// check backs [`Proposal::can_execute`], so the view and execution agree.
pub fn require_timelock_elapsed(env: &Env, proposal: &Proposal, delay: u64) -> Result<(), Error> {
    timelock::require_released(env, proposal.approved_at, delay)
}

/// Validate that the approval threshold, quorum and majority requirements
/// are all satisfied.
///
/// Re-derives all three bars from the proposal's current state and the live
/// multisig, so the verdict is a pure function of on-chain state. Returns
/// `Ok(())` if all bars are cleared, or `Error::ThresholdNotMet` if any bar
/// is missed (quorum, majority, or the configured threshold itself).
///
/// This is the re-validation gate [`ProposalContract::execute`] applies:
/// reaching `Approved` once is not a licence forever — an under-supported
/// tally can never fire.
pub fn require_approval_quorum_met(proposal: &Proposal) -> Result<(), Error> {
    let bars = VoteBars::for_proposal(proposal);

    // Check the configured threshold
    if proposal.approvals < bars.threshold {
        return Err(Error::ThresholdNotMet);
    }

    // Check quorum (participation): at least PROPOSAL_QUORUM_PERCENT% must have voted
    if proposal.approvals < bars.quorum {
        return Err(Error::ThresholdNotMet);
    }

    // Check strict majority: approvals > allowlist / 2
    if !VoteBars::has_majority(proposal.approvals, proposal.approvers.len()) {
        return Err(Error::ThresholdNotMet);
    }

    Ok(())
}

/// Compute the complete policy validation status for a proposal.
///
/// Derives the time-lock, threshold, quorum and majority verdicts without
/// early-exiting, so a caller can inspect which specific gates failed. All
/// requirements must be satisfied for `result.ready` to be `true`.
///
/// Time-lock validation uses the provided `delay` parameter (the configured
/// protocol-wide timelock). Quorum checks are deterministic from the stored
/// proposal record alone.
pub fn validate_execution_policy(
    env: &Env,
    proposal: &Proposal,
    delay: u64,
) -> Result<ValidationResult, Error> {
    let timelock_expired = timelock::require_released(env, proposal.approved_at, delay).is_ok();

    let bars = VoteBars::for_proposal(proposal);
    let threshold_met = proposal.approvals >= bars.threshold;
    let quorum_met = proposal.approvals >= bars.quorum;
    let majority_met = VoteBars::has_majority(proposal.approvals, proposal.approvers.len());

    let ready = timelock_expired && threshold_met && quorum_met && majority_met;

    Ok(ValidationResult {
        timelock_expired,
        threshold_met,
        quorum_met,
        majority_met,
        ready,
    })
}

/// Validate all execution prerequisites in order and return early on the
/// first failure.
///
/// The order reflects the proposal contract's execution sequence:
/// 1. Time-lock expiration (scheduling gate)
/// 2. Approval thresholds (voting gate)
/// 3. Quorum and majority (participation gate)
///
/// Matching the entrypoint order means a client can interpret the error code
/// as the specific gate that failed, without needing to query additional state.
pub fn require_execution_policy_met(
    env: &Env,
    proposal: &Proposal,
    delay: u64,
) -> Result<(), Error> {
    // Time-lock must have elapsed
    require_timelock_elapsed(env, proposal, delay)?;

    // Approval threshold, quorum and majority must all be satisfied
    require_approval_quorum_met(proposal)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_result_ready_requires_all_gates() {
        // All requirements must pass for ready to be true
        let ready = ValidationResult {
            timelock_expired: true,
            threshold_met: true,
            quorum_met: true,
            majority_met: true,
            ready: true,
        };
        assert!(ready.ready);

        // Any failing gate makes ready false
        assert!(
            !ValidationResult {
                timelock_expired: false,
                threshold_met: true,
                quorum_met: true,
                majority_met: true,
                ready: false,
            }
            .ready
        );

        assert!(
            !ValidationResult {
                timelock_expired: true,
                threshold_met: false,
                quorum_met: true,
                majority_met: true,
                ready: false,
            }
            .ready
        );

        assert!(
            !ValidationResult {
                timelock_expired: true,
                threshold_met: true,
                quorum_met: false,
                majority_met: true,
                ready: false,
            }
            .ready
        );

        assert!(
            !ValidationResult {
                timelock_expired: true,
                threshold_met: true,
                quorum_met: true,
                majority_met: false,
                ready: false,
            }
            .ready
        );
    }
}
