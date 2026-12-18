#![no_std]
//! # Astroid Proposal Contract
//!
//! Represents an action awaiting approval and drives it through the lifecycle
//! (PRD Doc 7 §Proposal):
//!
//! ```text
//! Created ─▶ Pending ─▶ Approved ─▶ Executed
//!    │          │           │
//!    ▼          ▼           ▼
//!  Cancelled  Rejected    Closed
//!            / Expired
//! ```
//!
//! A proposal links off-chain context — `wallet`, `policy` and `org` — so the
//! backend can reconstruct why money moved. The
//! contract records an explicit approver allow-list and an approval threshold;
//! reaching the threshold moves the proposal to `Approved`, after which it may
//! be `Executed` (marked done) and finally `Closed`. An approved proposal whose
//! off-chain action did not go through is marked `Failed`, a terminal state.
//!
//! ## Timelock
//!
//! Executing an approved proposal immediately lets a sudden takeover spend the
//! mandate before it is even visible. The contract therefore enforces a
//! mandatory minimum delay — the configured `timelock` (seconds) stored at
//! [`ProposalContract::initialize`] — between approval and execution. The
//! approval timestamp is recorded the moment the proposal reaches `Approved`,
//! and `execute` refuses with [`Error::TimelockNotExpired`] until
//! `approved_at + timelock` has passed. The `can_execute` view evaluates that
//! same gate, so it never advertises a proposal as executable while its delay
//! is still running.
//!
//! All of the delay's arithmetic and comparison lives in [`timelock`]: the
//! release instant (`approved_at + timelock`) is derived with checked math so
//! an unrepresentable deadline fails closed with [`Error::Overflow`] instead
//! of wrapping into the past, and the boundary is inclusive — `now ==
//! release_at` is already released, one second earlier is not. The
//! `timelock`, `release_at` and `timelock_status` views expose the stored
//! release criteria so a client can check the exact threshold before spending
//! a transaction on an attempt that would be refused.
//!
//! ## Quorum and majority
//!
//! A bare approval threshold can be gamed — `threshold = 1` on a ten-person
//! allow-list would execute on a single signature — so `execute` re-validates
//! the tally against two further bars before anything fires:
//!
//! * **Quorum (participation).** At least [`PROPOSAL_QUORUM_PERCENT`]% of the
//!   approver allow-list must have voted. The requirement is computed with
//!   integer scaling only — `ceil(approvers * percent / 100)`, never
//!   floating point — and rounded *up* so a partial vote can never round the
//!   bar away.
//! * **Majority (the vote itself).** The approvals must form a *strict*
//!   majority of the allow-list: `approvals > approvers / 2`. An exact tie is
//!   not a majority.
//!
//! The proposal's own configured `threshold` is re-checked as well — behind
//! the `Approved` state gate, which already guarantees it — as defence in
//! depth against a tally that somehow slipped below the bar it declared.
//!
//! Every shortfall reports the protocol-wide [`Error::ThresholdNotMet`]: a
//! missed quorum *is* a missed threshold (the participation bar was not
//! crossed), and the shared error enum already sits at the Stellar spec's
//! 50-case cap for contract errors, so there is no room for a dedicated
//! quorum code.
//!
//! ```text
//! approvals < threshold              ──▶ ProposalNotApproved (state gate)
//! approvals < quorum(allow-list)     ──▶ Error::ThresholdNotMet
//! approvals <= allow-list / 2 (tie)  ──▶ Error::ThresholdNotMet
//! otherwise                          ──▶ timelock / dependency gates, then run
//! ```
//!
//! All three bars are re-derived from the stored record on every call rather
//! than cached, so the verdict is a pure function of on-chain state and every
//! node agrees on it. The maths lives in [`VoteBars`] — the quorum
//! calculation and majority check helpers ([`VoteBars::quorum_required`],
//! [`VoteBars::majority_required`], [`VoteBars::has_majority`]) composed by
//! [`VoteBars::for_proposal`] and applied by [`VoteBars::ensure_met`] — and
//! the very same numbers are readable on-chain through the `vote_bars` view,
//! so a client can report *which* bar a tally missed instead of only that
//! execution was refused.
//!
//! ## Quorum and majority
//!
//! A bare approval threshold can be gamed — `threshold = 1` on a ten-person
//! allow-list would execute on a single signature — so `execute` re-validates
//! the tally against two further bars before anything fires:
//!
//! * **Quorum (participation).** At least [`PROPOSAL_QUORUM_PERCENT`]% of the
//!   approver allow-list must have voted. The requirement is computed with
//!   integer scaling only — `ceil(approvers * percent / 100)`, never
//!   floating point — and rounded *up* so a partial vote can never round the
//!   bar away.
//! * **Majority (the vote itself).** The approvals must form a *strict*
//!   majority of the allow-list: `approvals > approvers / 2`. An exact tie is
//!   not a majority.
//!
//! The proposal's own configured `threshold` is re-checked as well — behind
//! the `Approved` state gate, which already guarantees it — as defence in
//! depth against a tally that somehow slipped below the bar it declared.
//!
//! Every shortfall reports the protocol-wide [`Error::ThresholdNotMet`]: a
//! missed quorum *is* a missed threshold (the participation bar was not
//! crossed), and the shared error enum already sits at the Stellar spec's
//! 50-case cap for contract errors, so there is no room for a dedicated
//! quorum code.
//!
//! ```text
//! approvals < threshold              ──▶ ProposalNotApproved (state gate)
//! approvals < quorum(allow-list)     ──▶ Error::ThresholdNotMet
//! approvals <= allow-list / 2 (tie)  ──▶ Error::ThresholdNotMet
//! otherwise                          ──▶ timelock / dependency gates, then run
//! ```
//!
//! All three bars are re-derived from the stored record on every call rather
//! than cached, so the verdict is a pure function of on-chain state and every
//! node agrees on it.
//!
//! ## Dependency chaining
//!
//! A proposal may declare prerequisite proposals it depends on. `execute` then
//! refuses to run until every prerequisite has executed, which is what lets a
//! multi-step protocol upgrade or a staged asset allocation be sequenced
//! correctly: each step is its own proposal, approved on its own merits, but
//! the steps can only fire in order.
//!
//! ```text
//! #1 fund escrow ──▶ #2 migrate balances ──▶ #3 retire old module
//!                    (depends on #1)          (depends on #2)
//! ```
//!
//! The graph is acyclic by construction — see [`ProposalContract::create`] —
//! and a dependency that would close a cycle is rejected at creation time with
//! [`Error::CircularDependencyDetected`].
//!
//! ## Expiration gating
//!
//! A proposal may declare `expires_at`, a deadline after which its approval
//! window is closed. The deadline is compared against the deterministic ledger
//! clock (`env.ledger().timestamp()`), so every node evaluating the same ledger
//! agrees on whether the proposal is stale. `expires_at == 0` means the
//! proposal never expires.
//!
//! The deadline is re-evaluated against the current ledger on every call. A
//! Any invocation that encounters a stale proposal lazily records the terminal
//! `Expired` state, refunds the deposit, and emits an expiry event. The
//! permissionless [`ProposalContract::expire`] remains available to settle an
//! untouched stale proposal, and [`ProposalContract::cleanup_expired`] can
//! purge it afterwards.
//!
//! ```text
//! live (timestamp < expires_at) ──approve/execute/…──▶ normal transition
//! stale ──any interaction──────────▶ Expired (deposit refunded, event emitted)
//! Expired ──later interaction──────▶ no-op
//! Expired ──cleanup_expired()──────▶ purged
//! ```
//!
//! Functions: `create`, `approve`, `reject`, `cancel`, `expire`, `execute`,
//! `fail`, `close`, `cleanup_expired`, `prune_expired`, `prune_expired_batch`,
//! `prune_expired_range`, plus the `get`, `state`, `is_expired`,
//! `dependencies`, `dependencies_met`, `vote_bars` and `can_execute` views.
//! `initialize` also stores the mandatory per-proposal timelock.

mod timelock;

use astroid_interfaces::{MultisigClient, ProposalInterface, UpgradeableInterface};
// The lifecycle vocabulary lives in the interfaces crate so the multisig, the
// wallet and off-chain consumers all decode the same `u32` discriminants. The
// contract consumes the shared definition and re-exports it under its old name,
// so existing callers keep working against a single source of truth.
pub use astroid_interfaces::proposal::ProposalState;
use astroid_shared::auth;
use astroid_shared::constants::{
    INSTANCE_BUMP_AMOUNT, INSTANCE_LIFETIME_THRESHOLD, MAX_APPROVERS, MAX_DEPENDENCIES,
    MAX_PRUNE_BATCH, PERSISTENT_BUMP_AMOUNT, PERSISTENT_LIFETIME_THRESHOLD,
    PROPOSAL_QUORUM_PERCENT,
};
use astroid_shared::errors::Error;
use astroid_shared::events;
use astroid_shared::math::{checked_add, checked_add_u64, checked_mul_u64};
use astroid_shared::types::AssetAmount;
use astroid_shared::validation::require_non_empty;
use soroban_sdk::{
    contract, contractimpl, contracttype, token::TokenClient, Address, Env, String, Vec,
};

/// Stored proposal record. `approvers` is the allow-list of addresses eligible
/// to approve; `threshold` approvals move it to `Approved`. `dependencies` are
/// the ids of proposals that must have executed before this one may execute.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub proposer: Address,
    pub org: String,
    /// Links (opaque references owned by the backend / other contracts).
    pub wallet: String,
    pub policy: String,
    pub approvers: Vec<Address>,
    /// Prerequisite proposal ids, deduplicated and each strictly less than this
    /// proposal's own id. Empty for a proposal with no dependencies.
    pub dependencies: Vec<u64>,
    pub threshold: u32,
    pub approvals: u32,
    pub approval_weight: u32,
    pub state: ProposalState,
    pub created_at: u64,
    /// Ledger timestamp at which the proposal reached `Approved`; `0` until
    /// then. `execute` refuses to run until `approved_at + timelock` has
    /// passed, so an approved proposal cannot be executed the moment it is
    /// approved.
    pub approved_at: u64,
    pub deposit: Vec<AssetAmount>,
    /// Voting duration in seconds after `created_at`; the voting window closes
    /// at `created_at + voting_duration`. Overridden by `expires_at` if
    /// `expires_at != 0`. A `0` duration means the voting window is
    /// unbounded; expiry is then solely determined by `expires_at`.
    pub voting_duration: u64,
    /// Deadline after which the approval window is closed. `0` means never
    /// expires. Takes precedence over `voting_duration`-derived expiry.
    pub expires_at: u64,
    /// Grace period in seconds after `created_at` during which the proposer
    /// may cancel the proposal. `0` means no grace period limit.
    pub grace_period: u64,
}

/// Configuration for proposal timing parameters.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalTiming {
    /// Voting duration in seconds after `created_at`. `0` means unbounded;
    /// expiry is then solely determined by `expires_at`.
    pub voting_duration: u64,
    /// Deadline after which the approval window is closed. `0` means never
    /// expires. Takes precedence over `voting_duration`-derived expiry.
    pub expires_at: u64,
    /// Grace period in seconds after `created_at` during which the proposer
    /// may cancel the proposal. `0` means no grace period limit.
    pub grace_period: u64,
}

impl Proposal {
    /// Whether the proposal's deadline has been reached on the current ledger.
    ///
    /// Evaluated against `env.ledger().timestamp()` — the deterministic clock
    /// the host fixes for the whole invocation — so the answer is identical for
    /// every read of the same ledger. `expires_at == 0` encodes "no deadline"
    /// and never expires. The boundary is inclusive: `now == expires_at` is
    /// already expired.
    pub fn is_expired(&self, env: &Env) -> bool {
        self.expires_at != 0 && env.ledger().timestamp() >= self.expires_at
    }

    /// Whether the proposal may still change state: it has not gone stale and
    /// sits in one of the two live states.
    pub fn is_active(&self, env: &Env) -> bool {
        !self.is_expired(env)
            && matches!(self.state, ProposalState::Pending | ProposalState::Approved)
    }

    /// Whether `execute` would accept this proposal on the current ledger: it
    /// is live, sits in `Approved`, and the mandatory delay between approval
    /// and execution has elapsed.
    ///
    /// The last term is the same gate [`ProposalContract::execute`] applies,
    /// evaluated through [`require_timelock_elapsed`], so a client that
    /// pre-checks this view can never get an answer the entrypoint would then
    /// contradict — in particular it never reports a prematurely executable
    /// proposal while its timelock is still running. The check reads this
    /// contract's instance storage (the configured timelock), so it must be
    /// evaluated in the proposal contract's own context;
    /// [`ProposalContract::can_execute`] is the entrypoint form of the question.
    pub fn can_execute(&self, env: &Env) -> bool {
        self.is_active(env)
            && self.state == ProposalState::Approved
            && require_timelock_elapsed(env, self).is_ok()
    }
}

/// The three vote bars a tally must clear before [`ProposalContract::execute`]
/// may fire, derived from the proposal's allow-list, its configured
/// `threshold` and the protocol quorum percentage — see the module-level
/// *Quorum and majority* notes.
///
/// Every bar is recomputed from the stored record on each check rather than
/// cached, so the verdict is a pure function of on-chain state and every node
/// agrees on it. The struct is a [`contracttype`] so the same bars can be
/// read back through the [`ProposalContract::vote_bars`] view, letting a
/// client report *which* bar a tally missed instead of only that execution
/// was refused.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VoteBars {
    /// The approval threshold the proposal declared at creation.
    pub threshold: u32,
    /// Participation quorum: [`PROPOSAL_QUORUM_PERCENT`]% of the approver
    /// allow-list, rounded **up** so a partial vote can never round the bar
    /// away.
    pub quorum: u32,
    /// Strict majority: one past half of the approver allow-list. An exact
    /// tie never reaches it.
    pub majority: u32,
}

impl VoteBars {
    /// All three bars for `proposal`, re-derived from its allow-list size.
    pub fn for_proposal(proposal: &Proposal) -> Self {
        let eligible = proposal.approvers.len();
        Self {
            threshold: proposal.threshold,
            quorum: Self::quorum_required(eligible, PROPOSAL_QUORUM_PERCENT),
            majority: Self::majority_required(eligible),
        }
    }

    /// Quorum calculation helper: the number of approvals that makes a vote
    /// among `eligible` voters quorate — `percent`% of the approver
    /// allow-list, rounded **up**.
    ///
    /// Integer scaling only — `ceil(eligible * percent / 100)` computed with
    /// checked arithmetic — never floating point, so every node derives the
    /// identical integer. `percent` is clamped to 100, so a misconfigured
    /// percentage can never demand more than the whole allow-list. A result
    /// wider than `u32` saturates to `u32::MAX` instead of trapping or
    /// wrapping into a bar that could be met by a smaller tally.
    pub fn quorum_required(eligible: u32, percent: u32) -> u32 {
        // With `percent <= 100` the result never exceeds `eligible`, so the
        // checked path cannot fail; should it ever, fail closed by demanding
        // the whole allow-list rather than panicking (Issue #497).
        Self::checked_quorum_required(eligible, percent).unwrap_or(eligible)
    }

    /// Checked form of [`Self::quorum_required`]: `ceil(eligible * percent /
    /// 100)` through the shared checked `u64` helpers, so an out-of-range
    /// intermediate is [`Error::Overflow`] instead of a wrap or a panic.
    /// `percent` is clamped to 100.
    pub fn checked_quorum_required(eligible: u32, percent: u32) -> Result<u32, Error> {
        let percent = percent.min(100);
        let product = checked_mul_u64(eligible as u64, percent as u64)?;
        let rounded_up = checked_add_u64(product, 99)? / 100;
        u32::try_from(rounded_up).map_err(|_| Error::Overflow)
    }

    /// Majority check helper: the smallest number of approvals that exceeds
    /// half the allow-list — a strict majority. An exact tie (exactly half)
    /// never reaches it. Computed in `u64` and capped at `u32::MAX` so an
    /// allow-list near the type boundary cannot overflow into a false bar.
    pub fn majority_required(eligible: u32) -> u32 {
        u64::from(eligible)
            .checked_div(2)
            .and_then(|half| half.checked_add(1))
            .and_then(|bar| u32::try_from(bar).ok())
            .unwrap_or(u32::MAX)
    }

    /// Whether `approvals` forms a strict majority of the `eligible` voters.
    pub fn has_majority(approvals: u32, eligible: u32) -> bool {
        approvals >= Self::majority_required(eligible)
    }

    /// The binding bar: the largest of the threshold, quorum and majority —
    /// the approval count a tally must reach to clear all three at once.
    pub fn required(&self) -> u32 {
        self.threshold.max(self.quorum).max(self.majority)
    }

    /// Whether a tally of `approvals` clears *every* bar — the configured
    /// threshold, the participation quorum and the strict majority.
    pub fn met_by(&self, approvals: u32) -> bool {
        approvals >= self.threshold && approvals >= self.quorum && approvals >= self.majority
    }

    /// Refuse a tally that misses any bar with the protocol-wide
    /// [`Error::ThresholdNotMet`]; a missed quorum *is* a missed threshold,
    /// and the shared error enum is at the Stellar spec's 50-case cap, so one
    /// code covers all three bars.
    pub fn ensure_met(&self, approvals: u32) -> Result<(), Error> {
        if self.met_by(approvals) {
            Ok(())
        } else {
            Err(Error::ThresholdNotMet)
        }
    }
}

/// Live vote tally of one proposal against its bars (Issue #497), returned by
/// [`ProposalContract::tally`].
///
/// Derived on every read from the recorded approvals and the *live* multisig
/// (an approver removed from the signer set stops counting), with checked
/// arithmetic throughout:
///
/// * `approvals` / `approval_weight` — verified votes and their signer weight;
/// * `outstanding` — allow-listed approvers who are still signers and have
///   not voted yet: the most the tally can still grow by;
/// * `bars` — the threshold, quorum and majority the tally must clear;
/// * `quorum_reached` / `majority_reached` / `threshold_reached` — each bar
///   on its own (an exact tie never reaches the majority);
/// * `passed` — every bar is cleared;
/// * `defeated` — the proposal can no longer pass: even if every outstanding
///   approver voted for it, `approvals + outstanding` would stay below
///   [`VoteBars::required`].
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalTally {
    pub approvals: u32,
    pub approval_weight: u32,
    pub outstanding: u32,
    pub bars: VoteBars,
    pub quorum_reached: bool,
    pub majority_reached: bool,
    pub threshold_reached: bool,
    pub passed: bool,
    pub defeated: bool,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    ProposalCount,
    Multisig,
    /// Mandatory minimum delay in seconds between approval and execution,
    /// applied to every proposal (configured once at [initialize]).
    Timelock,
    Proposal(u64),
    Approval(u64, Address),
}

#[contract]
pub struct ProposalContract;

#[contractimpl]
impl ProposalContract {
    /// Initialize the id counter and the mandatory per-proposal timelock.
    /// Idempotent-guarded. `timelock` is the minimum number of seconds that
    /// must pass between a proposal's approval and its execution; `0` disables
    /// the delay.
    pub fn initialize(env: Env, timelock: u64, multisig: Address) -> Result<(), Error> {
        if env.storage().instance().has(&DataKey::ProposalCount) {
            return Err(Error::AlreadyInitialized);
        }
        MultisigClient::new(&env, &multisig).get_threshold();
        env.storage().instance().set(&DataKey::ProposalCount, &0u64);
        env.storage().instance().set(&DataKey::Timelock, &timelock);
        env.storage().instance().set(&DataKey::Multisig, &multisig);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    /// Create a proposal in `Pending` state. `proposer` must authorize. The
    /// approver allow-list must be non-empty and `threshold` within its size.
    ///
    /// `dependencies` lists prerequisite proposals that must have executed
    /// before this one may execute; pass an empty vector for an independent
    /// proposal. Each entry must name an existing proposal, and duplicates are
    /// collapsed so a prerequisite is read exactly once at execution time.
    ///
    /// **Acyclicity.** Proposal ids are assigned from a monotonic counter, and a
    /// dependency must name a proposal that already exists — so every edge in
    /// the graph points from a higher id to a strictly lower one, and a cycle
    /// would require an edge pointing forward. That is exactly what the
    /// `dependency >= id` check rejects, with
    /// [`Error::CircularDependencyDetected`]. Self-reference is the degenerate
    /// case of the same check. Because every edge strictly decreases the id,
    /// no sequence of edges can return to its starting proposal, so the graph
    /// is a DAG by construction and no traversal is needed.
    ///
    /// **Voting duration and expiry.** `voting_duration` seconds after creation
    /// the proposal's voting window closes (unless `expires_at` is set, which
    /// takes precedence). A `0` duration means the voting window is
    /// unbounded; expiry is then solely determined by `expires_at`. The
    /// `grace_period` limits proposer-initiated cancellation after creation.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        env: Env,
        proposer: Address,
        org: String,
        wallet: String,
        policy: String,
        approvers: Vec<Address>,
        dependencies: Vec<u64>,
        threshold: u32,
        deposit: Vec<AssetAmount>,
        timing: ProposalTiming,
    ) -> Result<u64, Error> {
        proposer.require_auth();
        require_non_empty(&org)?;
        let n = approvers.len();
        if n == 0 || n > MAX_APPROVERS {
            return Err(Error::InvalidInput);
        }
        let multisig = Self::multisig(&env)?;
        let multisig_client = MultisigClient::new(&env, &multisig);
        let mut unique_approvers = Vec::new(&env);
        let mut eligible_weight = 0i128;
        for approver in approvers.iter() {
            if unique_approvers.contains(&approver) {
                return Err(Error::AlreadyExists);
            }
            if !multisig_client.is_signer(&approver) {
                return Err(Error::NotASigner);
            }
            eligible_weight = checked_add(
                eligible_weight,
                multisig_client.get_signer_weight(&approver) as i128,
            )?;
            unique_approvers.push_back(approver);
        }
        if eligible_weight < multisig_client.get_threshold() as i128 {
            return Err(Error::InvalidThreshold);
        }
        if threshold == 0 || threshold > n {
            return Err(Error::InvalidThreshold);
        }
        if let Some(dep) = deposit.first() {
            if dep.amount <= 0 {
                return Err(Error::InvalidAmount);
            }
            TokenClient::new(&env, &dep.asset).transfer(
                &proposer,
                &env.current_contract_address(),
                &dep.amount,
            );
        }
        if timing.expires_at != 0 && timing.expires_at <= env.ledger().timestamp() {
            return Err(Error::InvalidInput);
        }

        if dependencies.len() > MAX_DEPENDENCIES {
            return Err(Error::InvalidInput);
        }

        let mut count: u64 = env
            .storage()
            .instance()
            .get(&DataKey::ProposalCount)
            .ok_or(Error::NotInitialized)?;
        let next = checked_add(count as i128, 1)?;
        count = u64::try_from(next).map_err(|_| Error::Overflow)?;
        let id = count;

        // Validate the declared prerequisites and collapse duplicates, so that
        // `execute` reads each prerequisite exactly once.
        let mut deps: Vec<u64> = Vec::new(&env);
        for dep in dependencies.iter() {
            // Any edge that does not point strictly backwards would close a
            // cycle (or be a self-reference); see the acyclicity note above.
            if dep >= id {
                return Err(Error::CircularDependencyDetected);
            }
            if !env.storage().persistent().has(&DataKey::Proposal(dep)) {
                return Err(Error::NotFound);
            }
            if !deps.contains(dep) {
                deps.push_back(dep);
            }
        }

        let proposal = Proposal {
            proposer: proposer.clone(),
            org,
            wallet,
            policy,
            approvers,
            dependencies: deps,
            threshold,
            approvals: 0,
            approval_weight: 0,
            deposit,
            state: ProposalState::Pending,
            created_at: env.ledger().timestamp(),
            approved_at: 0,
            voting_duration: timing.voting_duration,
            expires_at: timing.expires_at,
            grace_period: timing.grace_period,
        };
        env.storage()
            .persistent()
            .set(&DataKey::Proposal(id), &proposal);
        Self::bump(&env, id);
        env.storage()
            .instance()
            .set(&DataKey::ProposalCount, &count);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);

        events::proposal_created(&env, id, &proposer);
        Ok(id)
    }

    /// Approve a proposal. Caller must be an authorized multisig signer on the
    /// proposal allow-list and may approve only once. The existing participation
    /// threshold moves the proposal to `Approved`; execution additionally
    /// requires the live multisig weight threshold.
    ///
    /// If the deadline has passed, records `Expired`, refunds the deposit and
    /// emits the expiry event without recording this vote. The unchanged
    /// approval count is returned because returning an error would roll back
    /// the expiry transition and its event.
    pub fn approve(env: Env, caller: Address, id: u64) -> Result<u32, Error> {
        caller.require_auth();
        let mut proposal = Self::load(&env, id)?;
        if Self::expire_if_due(&env, id, &mut proposal)? {
            return Ok(proposal.approvals);
        }
        if proposal.state == ProposalState::Defeated {
            return Err(Error::ProposalDefeated);
        }
        if !matches!(
            proposal.state,
            ProposalState::Pending | ProposalState::Approved
        ) {
            return Err(Error::InvalidProposalState);
        }
        if !proposal.approvers.contains(&caller) {
            return Err(Error::NotAnApprover);
        }
        let multisig = Self::multisig(&env)?;
        let multisig_client = MultisigClient::new(&env, &multisig);
        if !multisig_client.is_signer(&caller) {
            return Err(Error::NotASigner);
        }
        let akey = DataKey::Approval(id, caller.clone());
        if env.storage().persistent().get(&akey).unwrap_or(false) {
            return Err(Error::AlreadySigned);
        }
        let multisig_threshold = multisig_client.get_threshold();
        let (previous_approvals, previous_weight) = if proposal.state == ProposalState::Approved {
            Self::live_approval_tally(&env, id, &proposal)?
        } else {
            (0, 0)
        };
        // A passed proposal stops accepting votes only once nothing more can
        // be gained: the multisig weight is met *and* the tally clears every
        // vote bar. Refusing earlier would strand a tied (or under-quorate)
        // `Approved` proposal forever, since execution re-checks the bars
        // (Issue #497).
        if proposal.state == ProposalState::Approved
            && previous_weight >= multisig_threshold
            && VoteBars::for_proposal(&proposal).met_by(previous_approvals)
        {
            return Err(Error::InvalidProposalState);
        }
        env.storage().persistent().set(&akey, &true);
        // Issue #537 — a vote must live as long as the proposal it backs: an
        // archived approval would silently drop out of the execution tally
        // (and make `execute` unreachable until restored), so it gets the same
        // persistent TTL as the proposal record.
        env.storage().persistent().extend_ttl(
            &akey,
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );
        let (approvals, approval_weight) = Self::live_approval_tally(&env, id, &proposal)?;
        proposal.approvals = approvals;
        proposal.approval_weight = approval_weight;
        let crossed_multisig_threshold =
            previous_weight < multisig_threshold && approval_weight >= multisig_threshold;
        if proposal.state == ProposalState::Pending && proposal.approvals >= proposal.threshold {
            // Issue #329 / #497 — every transition passes the canonical state
            // machine; an illegal edge is refused with an explicit error.
            Self::transition(&env, id, &mut proposal, ProposalState::Approved)?;
            // Record the moment of approval: the timelock only starts counting
            // once, when the threshold is reached, and is re-applied verbatim
            // (approval signatures cannot be retracted).
            proposal.approved_at = env.ledger().timestamp();
        } else if proposal.state == ProposalState::Approved && crossed_multisig_threshold {
            proposal.approved_at = env.ledger().timestamp();
        }
        Self::store(&env, id, &proposal);
        if crossed_multisig_threshold {
            events::proposal_weight_threshold_crossed(&env, id, &caller, approval_weight);
        }
        events::proposal_cast(&env, id, &caller, proposal.approvals);
        Ok(proposal.approvals)
    }

    /// Reject a proposal. Any approver may reject a pending proposal, which
    /// moves it to the terminal `Rejected` state and refunds the deposit.
    ///
    /// A stale proposal may not be rejected — it has left the approval window,
    /// so it is settled through [`ProposalContract::expire`] instead; the
    /// deposit is returned on either path.
    pub fn reject(env: Env, caller: Address, id: u64) -> Result<(), Error> {
        caller.require_auth();
        let mut proposal = Self::load(&env, id)?;
        if Self::expire_if_due(&env, id, &mut proposal)? {
            return Ok(());
        }
        if proposal.state != ProposalState::Pending {
            return Err(Error::InvalidProposalState);
        }
        if !proposal.approvers.contains(&caller) {
            return Err(Error::NotAnApprover);
        }
        // Issue #329 — every transition passes the canonical state machine.
        Self::transition(&env, id, &mut proposal, ProposalState::Rejected)?;
        if let Some(dep) = proposal.deposit.first() {
            TokenClient::new(&env, &dep.asset).transfer(
                &env.current_contract_address(),
                &proposal.proposer,
                &dep.amount,
            );
        }
        Self::store(&env, id, &proposal);
        events::proposal_rejected(&env, id, &caller);
        Ok(())
    }

    /// Cancel a proposal. Only the original proposer may cancel, and only before
    /// it is executed/closed.
    ///
    /// A proposal that has already gone stale is out of the cancellation
    /// window regardless of the grace period: cancelling is a live-proposal
    /// action and fails with [`Error::ProposalExpired`], leaving the deposit
    /// to be returned by [`ProposalContract::expire`].
    pub fn cancel(env: Env, caller: Address, id: u64) -> Result<(), Error> {
        caller.require_auth();
        let mut proposal = Self::load(&env, id)?;
        if Self::expire_if_due(&env, id, &mut proposal)? {
            return Ok(());
        }
        if caller != proposal.proposer {
            return Err(Error::Unauthorized);
        }
        // Issue #329 — cancelling is validated against the canonical state
        // machine, which admits the edge only from the two live states. A
        // `Rejected` proposal has already had its deposit refunded by
        // `reject`; admitting `(Rejected, Cancelled)` here would refund it a
        // second time, and a `Failed` record must stay `Failed`.
        if !proposal.state.may_transition(ProposalState::Cancelled) {
            return Err(Error::InvalidProposalState);
        }
        if proposal.grace_period != 0 {
            // Checked end-of-window: `created_at + grace_period` must be
            // representable as a ledger timestamp. An unrepresentable sum means
            // the window is effectively infinite (never closes), so cancellation
            // remains allowed — the deadline still bounds the proposal. This
            // avoids both a panic (from wrapping) and a silent saturation that
            // could mask a misconfiguration.
            let grace_end = match checked_add_u64(proposal.created_at, proposal.grace_period) {
                Ok(end) => end,
                Err(Error::Overflow) => u64::MAX,
                Err(e) => return Err(e),
            };
            if env.ledger().timestamp() > grace_end {
                return Err(Error::CancellationWindowClosed);
            }
        }
        Self::transition(&env, id, &mut proposal, ProposalState::Cancelled)?;
        if let Some(dep) = proposal.deposit.first() {
            TokenClient::new(&env, &dep.asset).transfer(
                &env.current_contract_address(),
                &proposal.proposer,
                &dep.amount,
            );
        }
        Self::store(&env, id, &proposal);
        events::proposal_cancelled(&env, id);
        Ok(())
    }

    /// Mark a proposal expired if its deadline has passed. Permissionless
    /// (anyone may trigger the transition; state gate protects correctness).
    ///
    /// This is a permissionless way to settle an untouched stale proposal. The
    /// deadline is re-read from `env.ledger().timestamp()` here rather than
    /// trusted from the caller: calling it before the deadline has passed
    /// fails with [`Error::InvalidProposalState`]. Recording the transition
    /// refunds the proposer's deposit and closes the proposal permanently.
    pub fn expire(env: Env, id: u64) -> Result<(), Error> {
        let mut proposal = Self::load(&env, id)?;
        if !Self::expire_if_due(&env, id, &mut proposal)? {
            return Err(Error::InvalidProposalState);
        }
        Ok(())
    }

    /// Purge an expired proposal from storage to reclaim space.
    ///
    /// Permissionless: anyone may trigger pruning of an expired proposal to
    /// incentivize ledger hygiene and recover storage footprint.
    ///
    /// Two gates, both re-read from the ledger, and both reported as
    /// [`Error::InvalidProposalState`]: the deadline must have passed (a
    /// proposal with no deadline at all can never be purged), and the proposal
    /// must be in a state that has already settled its deposit. Purging a
    /// still-live proposal would delete the record while the contract still
    /// holds the proposer's funds, so a stale pending or approved proposal is
    /// first settled through the same expiry transition. The proposal's
    /// approval flags are purged along with it.
    pub fn prune_expired(env: Env, id: u64) -> Result<(), Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        if !proposal.is_expired(&env) {
            return Err(Error::InvalidProposalState);
        }
        if !proposal.state.deposit_settled() {
            return Err(Error::InvalidProposalState);
        }
        Self::purge_proposal(&env, id, &proposal);
        Ok(())
    }

    /// Purge an expired proposal from storage to reclaim space.
    ///
    /// Preserved for backward-compatibility with existing callers; delegates
    /// directly to [`Self::prune_expired`].
    pub fn cleanup_expired(env: Env, id: u64) -> Result<(), Error> {
        Self::prune_expired(env, id)
    }

    /// Prune a batch of proposals by their IDs in a single transaction.
    ///
    /// Permissionless: anyone may trigger pruning of multiple expired proposals.
    /// For each proposal in `proposal_ids`, if it exists and is expired with deposit
    /// settled, its storage record and approval flags are purged.
    /// Stale pending or approved proposals are first transitioned to `Expired` and
    /// deposits refunded via [`Self::expire_if_due`].
    ///
    /// Non-existent proposals or proposals not yet eligible for pruning are skipped,
    /// ensuring that a single live or already-pruned proposal does not abort the batch.
    /// Returns the number of proposals successfully pruned.
    pub fn prune_expired_batch(env: Env, proposal_ids: Vec<u64>) -> Result<u32, Error> {
        if proposal_ids.len() > MAX_PRUNE_BATCH {
            return Err(Error::InvalidInput);
        }
        let mut pruned: u32 = 0;
        for id in proposal_ids.iter() {
            let Ok(mut proposal) = Self::load(&env, id) else {
                continue;
            };
            let _ = Self::expire_if_due(&env, id, &mut proposal);
            if proposal.is_expired(&env) && proposal.state.deposit_settled() {
                Self::purge_proposal(&env, id, &proposal);
                pruned = pruned.checked_add(1).ok_or(Error::Overflow)?;
            }
        }
        if pruned > 0 {
            events::proposal_pruned_batch(&env, pruned);
        }
        Ok(pruned)
    }

    /// Prune up to `limit` expired proposals across an ID range starting from `start_id`.
    ///
    /// Automatic / crank cleanup helper: scans proposal IDs `[start_id, start_id + limit)`
    /// and purges any proposal that has expired and settled its deposit.
    /// Returns the number of proposals successfully pruned.
    pub fn prune_expired_range(env: Env, start_id: u64, limit: u32) -> Result<u32, Error> {
        if limit == 0 || limit > MAX_PRUNE_BATCH {
            return Err(Error::InvalidInput);
        }
        let mut pruned: u32 = 0;
        let end_id = checked_add(start_id as i128, limit as i128)?;
        let end_id = u64::try_from(end_id).map_err(|_| Error::Overflow)?;
        for id in start_id..end_id {
            let Ok(mut proposal) = Self::load(&env, id) else {
                continue;
            };
            let _ = Self::expire_if_due(&env, id, &mut proposal);
            if proposal.is_expired(&env) && proposal.state.deposit_settled() {
                Self::purge_proposal(&env, id, &proposal);
                pruned = pruned.checked_add(1).ok_or(Error::Overflow)?;
            }
        }
        if pruned > 0 {
            events::proposal_pruned_range(&env, pruned);
        }
        Ok(pruned)
    }

    /// Execute an approved proposal. Only the proposer may execute (the actual
    /// value movement happens in the wallet/treasury; this records completion).
    ///
    /// Immediately after the state gate the tally itself is re-validated: the
    /// participation quorum, the configured `threshold` and a strict majority
    /// of the approver allow-list must all hold, or the call is refused with
    /// [`Error::ThresholdNotMet`] (see the module-level *Quorum and majority*
    /// notes). Reaching `Approved` once is therefore not a licence forever —
    /// an under-supported or merely-tied tally can never fire.
    ///
    /// The live multisig is then consulted (Issue #537): an engaged emergency
    /// lock refuses with [`Error::EmergencyLock`], a zero weighted threshold
    /// fails closed with [`Error::InvalidThreshold`], and verified approval
    /// weight below the threshold currently in force refuses with
    /// [`Error::ThresholdNotMet`] — so raising the threshold or removing an
    /// approving signer after approval is honoured at execution time.
    ///
    /// Every declared prerequisite must have executed first, otherwise the call
    /// fails with [`Error::PrerequisiteNotMet`] and nothing changes. This is
    /// checked after the timelock so that a proposal blocked only by its chain
    /// reports the dependency rather than a less specific error.
    ///
    /// The expiry gate runs first: a proposal whose deadline has been reached
    /// never fires and returns [`Error::ProposalExpired`]. Then the mandatory
    /// timelock applies — execution is refused with
    /// [`Error::TimelockNotExpired`] until `timelock` seconds have passed
    /// since approval — and only then is the dependency chain resolved. The
    /// ordering means a premature attempt is reported as a scheduling error
    /// rather than a (still accurate) dependency failure.
    pub fn execute(env: Env, caller: Address, id: u64) -> Result<(), Error> {
        caller.require_auth();
        let mut proposal = Self::load(&env, id)?;
        if proposal.state == ProposalState::Defeated {
            return Err(Error::ProposalDefeated);
        }
        if proposal.expires_at != 0 && (env.ledger().sequence() as u64) > proposal.expires_at {
            return Err(Error::ProposalExpired);
        }
        if proposal.is_expired(&env) {
            return Err(Error::ProposalExpired);
        }
        if Self::expire_if_due(&env, id, &mut proposal)? {
            return Ok(());
        }
        if caller != proposal.proposer {
            return Err(Error::Unauthorized);
        }
        if proposal.state != ProposalState::Approved {
            return Err(Error::ProposalNotApproved);
        }
        // Re-check the tally that earned `Approved` — quorum participation,
        // the configured threshold and a strict majority — and the live
        // multisig state (emergency lock, threshold sanity, signer weight) so
        // execution can never out-run the votes that authorised it.
        Self::verify_execution_threshold(&env, id, &mut proposal)?;
        // Mandatory timelock: an approved proposal may not be executed until
        // `timelock` seconds have elapsed since it was approved. Guards against
        // a sudden takeover executing freshly-approved proposals before honest
        // members can withdraw support, reporting the protocol-wide
        // [`Error::TimelockNotExpired`] constant for premature attempts. A `0`
        // timelock (disabled) has no effect. The same gate backs
        // [`Proposal::can_execute`], so the view and the entrypoint agree.
        require_timelock_elapsed(&env, &proposal)?;
        Self::ensure_dependencies_met(&env, id, &proposal)?;
        // Issue #329 — every transition passes the canonical state machine.
        Self::transition(&env, id, &mut proposal, ProposalState::Executed)?;
        if let Some(dep) = proposal.deposit.first() {
            TokenClient::new(&env, &dep.asset).transfer(
                &env.current_contract_address(),
                &proposal.proposer,
                &dep.amount,
            );
        }
        Self::store(&env, id, &proposal);
        events::proposal_executed(&env, id);
        Ok(())
    }

    /// Mark an approved proposal as `Failed` (terminal). Only the proposer may
    /// do so. Recording the failure explicitly keeps a broken step visible to
    /// anything that depends on it: a `Failed` prerequisite never satisfies a
    /// dependent proposal, so the chain stops instead of silently continuing.
    ///
    /// A proposal that has gone stale before being executed or failed is
    /// reported as [`Error::ProposalExpired`], not `Failed`: the deadline, not
    /// the action, is what ended it, and the deposit is returned by
    /// [`ProposalContract::expire`].
    pub fn fail(env: Env, caller: Address, id: u64) -> Result<(), Error> {
        caller.require_auth();
        let mut proposal = Self::load(&env, id)?;
        if Self::expire_if_due(&env, id, &mut proposal)? {
            return Ok(());
        }
        if caller != proposal.proposer {
            return Err(Error::Unauthorized);
        }
        if proposal.state != ProposalState::Approved {
            return Err(Error::ProposalNotApproved);
        }
        // Issue #329 — every transition passes the canonical state machine.
        Self::transition(&env, id, &mut proposal, ProposalState::Failed)?;
        Self::store(&env, id, &proposal);
        events::proposal_failed(&env, id);
        Ok(())
    }

    /// Close an executed proposal (terminal). Only the proposer may close.
    ///
    /// Deliberately *not* gated on the deadline: by the time this runs the
    /// proposal has already executed, so the approval window is moot and
    /// refusing the tidy-up after `expires_at` would only strand the record in
    /// `Executed`. The expiry gates guard transitions that still let a stale
    /// proposal influence the outcome.
    pub fn close(env: Env, caller: Address, id: u64) -> Result<(), Error> {
        caller.require_auth();
        let mut proposal = Self::load(&env, id)?;
        if Self::expire_if_due(&env, id, &mut proposal)? {
            return Ok(());
        }
        if caller != proposal.proposer {
            return Err(Error::Unauthorized);
        }
        if proposal.state != ProposalState::Executed {
            return Err(Error::InvalidProposalState);
        }
        // Issue #329 — every transition passes the canonical state machine.
        Self::transition(&env, id, &mut proposal, ProposalState::Closed)?;
        Self::store(&env, id, &proposal);
        events::proposal_closed(&env, id);
        Ok(())
    }

    /// Settle the vote of proposal `id` against its bars (Issue #497).
    /// Permissionless: the verdict is a pure function of on-chain state and
    /// the ledger clock, so anyone may record it.
    ///
    /// * A stale proposal is settled to `Expired` first (deposit refunded).
    /// * A live (`Pending` / `Approved`) proposal that can no longer pass —
    ///   see [`ProposalTally::defeated`] — moves to the terminal `Defeated`
    ///   state, refunds the deposit and publishes `("proposal", "defeated")`
    ///   plus the standard state-change event.
    /// * Anything else is left as-is.
    ///
    /// Returns the proposal's state after settlement.
    pub fn finalize(env: Env, id: u64) -> Result<ProposalState, Error> {
        let mut proposal = Self::load(&env, id)?;
        if Self::expire_if_due(&env, id, &mut proposal)? {
            return Ok(proposal.state);
        }
        if !proposal.state.is_live() {
            return Ok(proposal.state);
        }
        let tally = Self::compute_tally(&env, id, &proposal)?;
        if !tally.defeated {
            return Ok(proposal.state);
        }
        proposal.approvals = tally.approvals;
        proposal.approval_weight = tally.approval_weight;
        Self::transition(&env, id, &mut proposal, ProposalState::Defeated)?;
        Self::refund_deposit(&env, &proposal);
        Self::store(&env, id, &proposal);
        events::proposal_defeated(&env, id, tally.approvals, tally.bars.required());
        Ok(proposal.state)
    }

    /// The live vote tally of proposal `id` against its bars (Issue #497):
    /// verified approvals and weight, outstanding eligible votes, each bar,
    /// and whether the vote has passed or can no longer pass. Read through
    /// the same settle-first path as every view.
    pub fn tally(env: Env, id: u64) -> Result<ProposalTally, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        Self::compute_tally(&env, id, &proposal)
    }

    // --- views ---

    pub fn get(env: Env, id: u64) -> Result<Proposal, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        let (approvals, approval_weight) = Self::live_approval_tally(&env, id, &proposal)?;
        proposal.approvals = approvals;
        proposal.approval_weight = approval_weight;
        Ok(proposal)
    }

    /// The vote bars this proposal's tally must clear before `execute` will
    /// run: its configured `threshold`, the participation quorum
    /// ([`PROPOSAL_QUORUM_PERCENT`]% of the approver allow-list, integer
    /// scaled and rounded up) and a strict majority of that allow-list.
    ///
    /// The bars themselves never depend on the clock, but the record is read
    /// through the same settle-first path as every other view, so the answer
    /// is derived from exactly what `execute` would see: a client that only
    /// gets [`Error::ThresholdNotMet`] back can use this view to tell the
    /// caller *which* bar its tally missed.
    pub fn vote_bars(env: Env, id: u64) -> Result<VoteBars, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        Ok(VoteBars::for_proposal(&proposal))
    }

    /// The protocol-wide mandatory delay in seconds between a proposal's
    /// approval and its execution, as stored by
    /// [`ProposalContract::initialize`]. `0` means the delay is disabled.
    pub fn timelock(env: Env) -> u64 {
        timelock_delay(&env)
    }

    /// The ledger timestamp at which proposal `id` becomes executable: its
    /// stored approval stamp plus the configured
    /// [`timelock`](ProposalContract::timelock).
    ///
    /// `0` when the time-lock is not armed — the proposal is not approved yet,
    /// or the delay is disabled — which is the same "nothing to wait for"
    /// answer [`ProposalContract::timelock_status`] reports.
    ///
    /// Fails with [`Error::Overflow`] when the release instant cannot be
    /// expressed as a ledger timestamp, so a misconfigured delay is visible
    /// here rather than silently releasing the proposal early.
    pub fn release_at(env: Env, id: u64) -> Result<u64, Error> {
        let proposal = Self::load(&env, id)?;
        timelock::release_at(proposal.approved_at, timelock_delay(&env))
    }

    /// The full time-lock verdict for proposal `id` on the current ledger:
    /// its approval stamp, the delay applied, the release instant, the seconds
    /// still to wait, and whether the cooling-off period is armed and/or has
    /// elapsed.
    ///
    /// Derived through the same [`timelock`] checks `execute` applies, so a
    /// client that polls this view learns exactly when the next attempt will
    /// stop being refused — and never gets an answer the entrypoint would
    /// then contradict. Unlike the other views it deliberately does not settle
    /// an expired proposal first: the time-lock question is asked of the
    /// stored record so a proposal that is both stale and cooling off still
    /// reports its delay rather than hiding behind the deadline.
    pub fn timelock_status(env: Env, id: u64) -> Result<timelock::TimeLockStatus, Error> {
        let proposal = Self::load(&env, id)?;
        timelock::time_lock_status(&env, proposal.approved_at, timelock_delay(&env))
    }

    // --- internal helpers ---

    /// Materialize expiry when an interaction observes a stale or already
    /// expired proposal. Returning success commits the transition, refund and
    /// event together and makes subsequent interactions idempotent.
    fn expire_if_due(env: &Env, id: u64, proposal: &mut Proposal) -> Result<bool, Error> {
        if proposal.state == ProposalState::Expired {
            return Ok(true);
        }
        if !matches!(
            proposal.state,
            ProposalState::Pending | ProposalState::Approved
        ) || !proposal.is_expired(env)
        {
            return Ok(false);
        }

        // Issue #329 — the expiry transition passes the canonical state
        // machine too (it is reachable only from the two live states).
        Self::transition(env, id, proposal, ProposalState::Expired)?;
        if let Some(dep) = proposal.deposit.first() {
            TokenClient::new(env, &dep.asset).transfer(
                &env.current_contract_address(),
                &proposal.proposer,
                &dep.amount,
            );
        }
        Self::store(env, id, proposal);
        events::proposal_expired(env, id);
        Ok(true)
    }

    /// Move `proposal` to `next` through the canonical state machine
    /// (Issue #497). An edge the table does not admit is refused with
    /// [`Error::InvalidProposalState`] — never a panic — and every accepted
    /// edge publishes the standard `("proposal", "state", id)` event carrying
    /// the `from` / `to` discriminants. The caller persists the record.
    fn transition(
        env: &Env,
        id: u64,
        proposal: &mut Proposal,
        next: ProposalState,
    ) -> Result<(), Error> {
        let from = proposal.state;
        if !from.may_transition(next) {
            return Err(Error::InvalidProposalState);
        }
        proposal.state = next;
        events::proposal_state_changed(env, id, from as u32, next as u32);
        Ok(())
    }

    /// Return the proposer's deposit, if any.
    fn refund_deposit(env: &Env, proposal: &Proposal) {
        if let Some(dep) = proposal.deposit.first() {
            TokenClient::new(env, &dep.asset).transfer(
                &env.current_contract_address(),
                &proposal.proposer,
                &dep.amount,
            );
        }
    }

    /// Derive the [`ProposalTally`] from recorded votes and the live
    /// multisig. Checked arithmetic throughout; nothing is persisted.
    fn compute_tally(env: &Env, id: u64, proposal: &Proposal) -> Result<ProposalTally, Error> {
        let (approvals, approval_weight) = Self::live_approval_tally(env, id, proposal)?;
        let multisig = Self::multisig(env)?;
        let multisig_client = MultisigClient::new(env, &multisig);
        let mut outstanding = 0u32;
        for approver in proposal.approvers.iter() {
            let voted: bool = env
                .storage()
                .persistent()
                .get(&DataKey::Approval(id, approver.clone()))
                .unwrap_or(false);
            if !voted && multisig_client.is_signer(&approver) {
                outstanding = outstanding.checked_add(1).ok_or(Error::Overflow)?;
            }
        }
        let bars = VoteBars::for_proposal(proposal);
        let eligible = proposal.approvers.len();
        let reachable = approvals.checked_add(outstanding).ok_or(Error::Overflow)?;
        let passed = bars.met_by(approvals);
        Ok(ProposalTally {
            approvals,
            approval_weight,
            outstanding,
            bars,
            quorum_reached: approvals >= bars.quorum,
            majority_reached: VoteBars::has_majority(approvals, eligible),
            threshold_reached: approvals >= bars.threshold,
            passed,
            defeated: !passed && reachable < bars.required(),
        })
    }

    fn load(env: &Env, id: u64) -> Result<Proposal, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Proposal(id))
            .ok_or(Error::NotFound)
    }

    fn store(env: &Env, id: u64, proposal: &Proposal) {
        env.storage()
            .persistent()
            .set(&DataKey::Proposal(id), proposal);
        Self::bump(env, id);
    }

    /// Refuse to execute a proposal whose tally does not clear every vote bar.
    ///
    /// The bars are derived afresh from the stored record on each call —
    /// nothing is cached — by [`VoteBars::for_proposal`], and checked in
    /// order of increasing strictness:
    ///
    /// 1. the proposal's configured `threshold` (defence in depth: the
    ///    `Approved` state gate in `execute` already guarantees it);
    /// 2. the participation quorum — at least [`PROPOSAL_QUORUM_PERCENT`]% of
    ///    the allow-list must have voted, rounded up;
    /// 3. a strict majority of the allow-list (an exact tie is not a
    ///    majority).
    ///
    /// Every shortfall reports [`Error::ThresholdNotMet`] (see
    /// [`VoteBars::ensure_met`]).
    ///
    /// Nothing is mutated: a refusal leaves the proposal `Approved` and free
    /// to be re-attempted, failed or cancelled.
    fn ensure_vote_valid(proposal: &Proposal) -> Result<(), Error> {
        VoteBars::for_proposal(proposal).ensure_met(proposal.approvals)
    }

    /// Issue #537 — the single threshold gate every execution path goes
    /// through (`execute` and the `can_execute` view), so the entrypoint and
    /// the view can never disagree about whether a proposal may fire.
    ///
    /// Re-derives the tally from storage and the *live* multisig — never the
    /// counters cached on the record — refreshes those counters on `proposal`,
    /// and then requires, in order:
    ///
    /// 1. the allow-list vote bars (configured `threshold`, participation
    ///    quorum, strict majority) — [`Error::ThresholdNotMet`];
    /// 2. the multisig gate, see [`Self::ensure_multisig_threshold`].
    ///
    /// Read-only: nothing is persisted here, so a refusal leaves the stored
    /// proposal untouched and free to be re-attempted once support recovers.
    fn verify_execution_threshold(
        env: &Env,
        id: u64,
        proposal: &mut Proposal,
    ) -> Result<(), Error> {
        let (approvals, approval_weight) = Self::live_approval_tally(env, id, proposal)?;
        proposal.approvals = approvals;
        proposal.approval_weight = approval_weight;
        Self::ensure_vote_valid(proposal)?;
        Self::ensure_multisig_threshold(env, approval_weight)
    }

    /// Require the backing multisig to authorize enacting a decision carrying
    /// `approval_weight` of verified signer weight:
    ///
    /// * the multisig's emergency lock must be released — a locked multisig
    ///   cannot enact governance, so execution fails with
    ///   [`Error::EmergencyLock`];
    /// * the weighted threshold in force must be non-zero — a zero threshold
    ///   would let any (even empty) approval set through, so it fails closed
    ///   with [`Error::InvalidThreshold`] instead of executing;
    /// * the verified approval weight must meet or exceed that threshold,
    ///   otherwise [`Error::QUORUM_NOT_MET`] (the dedicated weighted-quorum
    ///   code introduced for issue #459).
    ///
    /// The threshold is read on every call, so a threshold raised (or a signer
    /// removed) after a proposal reached `Approved` is honoured at execution.
    fn ensure_multisig_threshold(env: &Env, approval_weight: u32) -> Result<(), Error> {
        let multisig = Self::multisig(env)?;
        let multisig_client = MultisigClient::new(env, &multisig);
        if multisig_client.is_locked() {
            return Err(Error::EmergencyLock);
        }
        let multisig_threshold = multisig_client.get_threshold();
        if multisig_threshold == 0 {
            return Err(Error::InvalidThreshold);
        }
        // Shared threshold verification (Issue #450): the same checked
        // comparison the multisig itself runs, so the proposal can never
        // disagree with governance about whether a tally is quorate.
        auth::require_threshold(approval_weight, multisig_threshold, Error::QUORUM_NOT_MET)
    }

    fn live_approval_tally(env: &Env, id: u64, proposal: &Proposal) -> Result<(u32, u32), Error> {
        let multisig = Self::multisig(env)?;
        let multisig_client = MultisigClient::new(env, &multisig);
        let mut approvals = 0u32;
        let mut weight = 0i128;
        for approver in proposal.approvers.iter() {
            let akey = DataKey::Approval(id, approver.clone());
            let approved: bool = env.storage().persistent().get(&akey).unwrap_or(false);
            if approved {
                // Keep every recorded vote alive alongside the proposal each
                // time the tally is taken (approve / execute), so a slow
                // approval round can never lose its earliest votes.
                env.storage().persistent().extend_ttl(
                    &akey,
                    PERSISTENT_LIFETIME_THRESHOLD,
                    PERSISTENT_BUMP_AMOUNT,
                );
            }
            if approved && multisig_client.is_signer(&approver) {
                let next = checked_add(approvals as i128, 1)?;
                approvals = u32::try_from(next).map_err(|_| Error::Overflow)?;
                // Shared weight accumulation (Issue #450): checked, and
                // narrowed back to `u32` in one place so an unrepresentable
                // tally fails closed instead of truncating.
                weight = auth::add_weight(weight, multisig_client.get_signer_weight(&approver))?;
            }
        }
        let approval_weight = auth::narrow_weight(weight)?;
        Ok((approvals, approval_weight))
    }

    fn multisig(env: &Env) -> Result<Address, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Multisig)
            .ok_or(Error::NotInitialized)
    }

    /// Require that every prerequisite proposal has executed.
    ///
    /// Dependencies are deduplicated at creation time and each entry is one
    /// storage read, so a check costs exactly as many reads as the proposal has
    /// distinct prerequisites — and short-circuits on the first unmet one. A
    /// prerequisite that has been cancelled, rejected, expired or explicitly
    /// marked `Failed` can never become executed, but it is reported the same
    /// way: the dependent proposal simply cannot run.
    ///
    /// Dependency resolution is observable: validation publishes
    /// `("proposal", "dep_ok")` when the whole chain is satisfied, or
    /// `("proposal", "dep_fail")` carrying the id of the first unmet
    /// prerequisite when it is not.
    fn ensure_dependencies_met(env: &Env, id: u64, proposal: &Proposal) -> Result<(), Error> {
        for dep in proposal.dependencies.iter() {
            let prerequisite = Self::load(env, dep)?;
            if !prerequisite.state.has_executed() {
                events::proposal_dependency_failed(env, id, dep);
                return Err(Error::PrerequisiteNotMet);
            }
        }
        events::proposal_dependency_satisfied(env, id, proposal.dependencies.clone());
        Ok(())
    }

    fn bump(env: &Env, id: u64) {
        env.storage().persistent().extend_ttl(
            &DataKey::Proposal(id),
            PERSISTENT_LIFETIME_THRESHOLD,
            PERSISTENT_BUMP_AMOUNT,
        );
    }

    fn purge_proposal(env: &Env, id: u64, proposal: &Proposal) {
        env.storage().persistent().remove(&DataKey::Proposal(id));
        for approver in proposal.approvers.iter() {
            env.storage()
                .persistent()
                .remove(&DataKey::Approval(id, approver));
        }
        events::proposal_pruned(env, id);
        events::proposal_cleaned(env, id);
    }
}

/// The protocol-wide timelock in seconds, stored once by
/// [`ProposalContract::initialize`]. `0` (the default before `initialize`
/// runs, and an explicit `0` afterwards) disables the delay.
fn timelock_delay(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::Timelock)
        .unwrap_or(0)
}

/// Refuse to release a proposal until the mandatory delay between approval and
/// execution has elapsed on the current ledger.
///
/// A thin adapter onto [`timelock::require_released`]: it reads the configured
/// delay and hands the proposal's approval stamp to the time-lock check, which
/// owns the release-instant arithmetic, the inclusive boundary and the
/// fail-closed overflow handling. `0` (disabled) and a record stamped before
/// any delay applied (`approved_at == 0`) leave the time-lock unarmed and pass
/// immediately; every premature attempt reports the deterministic
/// [`Error::TimelockNotExpired`]. [`Proposal::can_execute`] runs the very same
/// gate.
fn require_timelock_elapsed(env: &Env, proposal: &Proposal) -> Result<(), Error> {
    timelock::require_released(env, proposal.approved_at, timelock_delay(env))
}

// ---------------------------------------------------------------------------
// Status surface, exposed through the shared `ProposalInterface`.
//
// Declaring these in the trait impl (rather than an inherent one) is what makes
// the contract's entrypoints provably match the cross-contract client other
// contracts are generated against. Each read settles a stale proposal first,
// so the answer always reflects the deterministic ledger clock.
// ---------------------------------------------------------------------------
#[contractimpl]
impl ProposalInterface for ProposalContract {
    /// Current lifecycle state of proposal `id`.
    fn state(env: Env, id: u64) -> Result<ProposalState, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        Ok(proposal.state)
    }

    /// Whether the proposal's deadline has been reached on the current ledger
    /// (and it therefore has a deadline at all). Lets a client check before
    /// spending a transaction on a stale proposal.
    fn is_expired(env: Env, id: u64) -> Result<bool, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        Ok(proposal.state == ProposalState::Expired || proposal.is_expired(&env))
    }

    /// Whether the proposal has completed its action — `Executed` or `Closed`
    /// (the only terminal states reachable from a successful run). This is the
    /// completion check downstream contracts should read before chaining onto a
    /// proposal, so dependency resolution needs no private state.
    fn is_executed(env: Env, id: u64) -> Result<bool, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        Ok(proposal.state.has_executed())
    }

    /// The prerequisite proposal ids this proposal declares.
    fn dependencies(env: Env, id: u64) -> Result<Vec<u64>, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        Ok(proposal.dependencies)
    }

    /// Whether every prerequisite has executed — the same question `execute`
    /// asks, exposed so callers can check before spending a transaction on it.
    fn dependencies_met(env: Env, id: u64) -> Result<bool, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        Ok(Self::ensure_dependencies_met(&env, id, &proposal).is_ok())
    }

    /// Whether `execute` would accept this proposal on the current ledger:
    /// live (not past its deadline), `Approved`, the tally still clearing the
    /// quorum / threshold / majority bars, the mandatory delay since approval
    /// elapsed, and every prerequisite executed. The conjunction of exactly
    /// the gates `execute` applies, in the order it applies them, so a client
    /// can check before spending a transaction on it and never get an answer
    /// the entrypoint would then contradict.
    fn can_execute(env: Env, id: u64) -> Result<bool, Error> {
        let mut proposal = Self::load(&env, id)?;
        Self::expire_if_due(&env, id, &mut proposal)?;
        if !proposal.can_execute(&env) {
            return Ok(false);
        }
        if Self::verify_execution_threshold(&env, id, &mut proposal).is_err() {
            return Ok(false);
        }
        Ok(Self::ensure_dependencies_met(&env, id, &proposal).is_ok())
    }
}

// ---------------------------------------------------------------------------
// Registry-gated upgrades, exposed through the shared `UpgradeableInterface`.
// ---------------------------------------------------------------------------
#[contractimpl]
impl UpgradeableInterface for ProposalContract {
    /// Record (or rotate) who may upgrade this contract and which registry
    /// authorizes the new code. Bootstrapped by the deployer alongside
    /// `initialize`; afterwards only the current upgrade admin may rotate it.
    fn set_upgrade_authority(
        env: Env,
        caller: Address,
        admin: Address,
        registry: Address,
    ) -> Result<(), Error> {
        astroid_interfaces::upgrade::set_authority(&env, &caller, &admin, &registry)
    }

    /// Read the recorded upgrade authority.
    fn get_upgrade_authority(
        env: Env,
    ) -> Result<astroid_interfaces::upgrade::UpgradeAuthority, Error> {
        astroid_interfaces::upgrade::get_authority(&env)
    }

    /// Replace this contract's code with `wasm_hash`.
    ///
    /// Two gates must pass: `caller` must be the recorded upgrade admin, and
    /// `wasm_hash` must be approved for `ModuleKind::Proposal` in the registry.
    /// Any other outcome leaves the contract running its current code.
    fn upgrade(env: Env, caller: Address, wasm_hash: soroban_sdk::BytesN<32>) -> Result<(), Error> {
        astroid_interfaces::upgrade::perform(
            &env,
            &caller,
            astroid_shared::types::ModuleKind::Proposal,
            wasm_hash,
        )
    }
}

#[cfg(test)]
mod test;
