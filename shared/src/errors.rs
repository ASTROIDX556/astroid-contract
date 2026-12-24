//! Deterministic, protocol-wide error codes.
//!
//! Every contract returns variants of this single enum so that off-chain
//! consumers (the Astroid API, SDK and dashboard) can map a stable `u32` code
//! to a meaningful message. Numeric values are grouped by domain and MUST NOT
//! be reordered or reused once released — they are part of the public ABI.
//!
//! Because all eight contracts share this one enum, "which code does a given
//! contract return" is a single lookup with no per-contract overrides to drift.
//! Four invariants keep the mapping deterministic, and each is enforced by a
//! test in `shared/src/test.rs`:
//!
//! 1. **Explicit and unique** — every variant carries a hand-written
//!    discriminant, and no two variants share a code.
//! 2. **Non-overlapping domains** — each contract's codes occupy a distinct
//!    numeric range, so a code can be attributed to exactly one contract.
//! 3. **Never reused** — a retired code stays empty forever, so a stale
//!    integrator can never decode a fresh failure as a retired meaning.
//! 4. **Documented and named by convention** — every variant of every error
//!    enum here carries a doc comment explaining what triggers it, and its
//!    published `wire_name()` is `UPPER_SNAKE_CASE` and unique within its
//!    table, which is the form off-chain consumers key their catalogues off.
//!    This one is checked by reading this file's own source at test time
//!    (`error_variants_are_documented`) and by walking each table
//!    (`error_wire_names_are_upper_snake_case_and_unique`), because a missing
//!    doc comment or a mis-spelled name is otherwise invisible to the compiler.
//!
//! The protocol-wide table deliberately holds more cases than Soroban's
//! `#[contracterror]` spec admits (`VecM<.., 50>`), so the enum is annotated
//! `#[contracterror(export = false)]` to skip only the optional `contractspecv0`
//! metadata section; every code, its name and its numeric value are unaffected,
//! and the conversions to [`soroban_sdk::Error`] remain derived. Contract-specific
//! codes that do not belong in the shared numeric bands live in their own tables
//! ([`BudgetError`], [`MilestoneError`]), which are held to the same
//! documentation, naming and uniqueness rules.

use soroban_sdk::contracterror;

// `export = false`: the spec XDR for an error enum is limited to 50 cases
// (`ScSpecUdtErrorEnumV0.cases: VecM<_, 50>`), while the workspace references
// more than 50 distinct codes, so spec generation would not compile. Only the
// optional `contractspecv0` metadata section is skipped — every code, its
// name and its numeric value are unaffected.
#[contracterror(export = false)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    // --- Generic / lifecycle (1-6) ---
    /// The record the call refers to does not exist: an unknown escrow, budget,
    /// wallet, policy, proposal, organization, module or version key — or an
    /// operation that revokes or removes something that was never set. Nothing
    /// is created as a side effect of the lookup.
    NotFound = 1,
    /// A create call would overwrite a record that already exists: a duplicate
    /// registration, a re-registered organization, module or policy, a
    /// re-added approver, signer or asset, or a second escrow for an id already
    /// in use. The existing record is left untouched.
    AlreadyExists = 2,
    /// The caller is not the party authorized for this record and did not sign
    /// the required authorization. This is the single role-check code for the
    /// whole protocol: only the owner may spend a budget, only the admin may
    /// register a module, only a listed approver may act on a proposal.
    #[allow(dead_code)]
    Unauthorized = 3,
    /// An argument failed validation: a malformed parameter, an empty
    /// identifier, a structurally invalid rule tree or recipient list, or a
    /// value outside the range the entrypoint accepts. The call is rejected
    /// before any state is read or written.
    InvalidInput = 4,
    /// `initialize` has not run, so the instance state this entrypoint needs
    /// (admin, signer set, timelock or guardian) is absent. The contract must
    /// be initialized before the call can be served.
    NotInitialized = 5,
    /// `initialize` was called on a contract that already holds instance
    /// state. Initialization is one-shot: the repeat is refused rather than
    /// silently overwriting the existing admin, signers or configuration.
    AlreadyInitialized = 6,

    // --- Value / arithmetic (10-12) ---
    /// The operation would move more than the source holds: a debit larger than
    /// the recorded balance, a transfer the payer cannot fund, or a release the
    /// escrow, budget or treasury cannot cover. No funds move and no balance
    /// is debited.
    InsufficientFunds = 10,
    /// A checked arithmetic step left the representable range (an `i128`/`u64`
    /// result that wraps, or a narrowing cast that does not fit), so the result
    /// cannot be encoded. Reported instead of wrapping — the release profile
    /// keeps `overflow-checks` on, and all value math goes through the checked
    /// helpers in [`math`](crate::math) rather than panicking.
    Overflow = 11,
    /// The amount is not usable: zero where a strictly positive value is
    /// required, a negative value anywhere, or a payout larger than the balance
    /// or vested schedule that remains. Rejected before the token is called.
    InvalidAmount = 12,

    // --- Policy (20-29) ---
    /// The wallet's active policy refused the spend: the policy is disabled,
    /// the asset is blacklisted, no rule matches, a whitelist misses, or the
    /// amount exceeds the policy's per-transaction `max_amount`. The spend does
    /// not proceed — an agent cannot override its own policy.
    PolicyDenied = 20,
    /// The multisig's emergency lock is engaged, so changes to the member set
    /// and other governance state are refused until the lock is released.
    /// Outbound spends are not blocked by this lock.
    EmergencyLock = 21,
    /// The recipient appears on the policy's restricted (blocklisted) list, so
    /// the transfer is refused before the token is called.
    PolicyRecipientRestricted = 22,
    /// The merchant appears on the policy's blocked-merchant list, so the
    /// spend is refused.
    PolicyMerchantBlocked = 23,
    /// The spend's category appears on the policy's restricted-category list,
    /// so the spend is refused.
    PolicyCategoryRestricted = 24,
    /// The policy's expiry has passed; the policy is no longer active and
    /// refuses every spend. Distinct from the generic [`PolicyDenied`] so
    /// callers can react specifically to an expired policy.
    PolicyExpired = 25,
    /// A caller without governance rights attempted to modify the policy
    /// configuration (enable/disable, rotate, update rules, etc.). The
    /// request is refused before any state is changed.
    PolicyUnauthorizedSigner = 26,
    /// VELOCITY_LIMIT_EXCEEDED: an outbound spend would push the volume moved
    /// out of a wallet within its rolling velocity window past the configured
    /// ceiling. Nothing moves; the spend may succeed once older volume ages
    /// out of the window.
    VelocityLimitExceeded = 27,
    /// A policy constraint was not satisfied: the transaction violates a
    /// configured rule (e.g. recipient not whitelisted, asset not allowed,
    /// category restricted, amount exceeds limit). This provides a more
    /// specific error than [`Error::PolicyDenied`] for off-chain consumers
    /// to distinguish policy constraint violations from a disabled/expired policy.
    PolicyConstraintUnmet = 28,
    /// POLICY_MAX_AMOUNT_EXCEEDED: the amount is above the policy's
    /// single-transaction ceiling (`Policy::max_amount`), so the composed
    /// evaluation pipeline (Issue #499) refuses it with a dedicated code rather
    /// than the generic [`Error::PolicyDenied`]. A ceiling of `0` means no
    /// ceiling and this code can never be reported. Code 29 keeps the value
    /// distinct from the broader [`Error::PolicyConstraintUnmet`] (28).
    PolicyMaxAmountExceeded = 29,

    // --- Registry (30-39) ---
    /// The protocol registry is frozen: every mutating registry entrypoint
    /// (module registration, version pointers, role changes, upgrades)
    /// aborts. Read paths stay available so integrators can still inspect the
    /// registry during an incident.
    RegistryFrozen = 30,
    /// Routing was asked for a module version that is flagged deprecated.
    /// Deprecated modules are not selectable for new traffic — the caller must
    /// route to the successor version, or use the explicit legacy-read path.
    ModuleDeprecated = 31,
    /// CIRCULAR_UPGRADE: a module upgrade would move a module's pointer onto
    /// the implementation it already runs, or back onto one it has already left
    /// — closing a loop in the upgrade path instead of advancing it (Issue #249).
    /// Distinct from [`Error::InvalidInput`] so deployment tooling that walks
    /// upgrade paths can tell a cycle apart from a malformed request and stop
    /// walking rather than retrying.
    CircularUpgrade = 32,
    /// INVALID_UPGRADE_ADDRESS: the target address for a module registration or
    /// upgrade is a zero address (all bytes zero) or otherwise not a valid
    /// contract principal. Distinct from [`Error::InvalidInput`] so off-chain
    /// tooling can distinguish an invalid address from other malformed arguments.
    InvalidUpgradeAddress = 33,
    /// VERSION_NOT_MONOTONIC: a version registration or upgrade would violate
    /// strict monotonicity — the target version is not strictly greater than the
    /// module's current pinned version. Distinct from [`Error::CircularUpgrade`]
    /// to allow callers to differentiate a backwards jump from a cycle onto the
    /// same version.
    VersionNotMonotonic = 34,
    /// INVALID_UPGRADE_PATH: a version registration would not advance the
    /// module kind's upgrade path — the requested version is at or below the
    /// latest version already published for that kind, i.e. a duplicate or a
    /// downgrade. Nothing is written, so the published path stays strictly
    /// increasing (Issue #500).
    InvalidUpgradePath = 35,
    /// VERSION_ALREADY_EXISTS: a version registration would bind a WASM hash
    /// that is already published for the same module kind. A version record is
    /// immutable and one implementation hash names exactly one version per
    /// kind, so the repeat is refused instead of publishing a second alias for
    /// the same bytecode (Issue #500).
    VersionAlreadyExists = 36,
    /// INVALID_ADDRESS: a provided address is a zero address or invalid.
    InvalidAddress = 37,
    /// MODULE_ALREADY_REGISTERED: a module identifier is already registered in the registry.
    ModuleAlreadyRegistered = 38,
    /// UNAUTHORIZED_UPGRADE: a contract upgrade was invoked by a caller other
    /// than the designated multisig governance contract registered in the
    /// registry (Issue #589).
    UnauthorizedUpgrade = 39,

    // --- Budget (40-49) ---
    /// The spend would breach the budget: the per-asset limit for this token,
    /// or the aggregate ceiling for the period once rollover and any deficit
    /// carry-forward have been applied. Nothing is spent and the recorded
    /// utilization is unchanged.
    BudgetExceeded = 40,
    /// The budget is frozen, so no spend, release or limit change is permitted
    /// while the freeze holds.
    BudgetFrozen = 41,
    /// The budget is archived — a terminal state. It can no longer be spent,
    /// topped up or reconfigured; only archival bookkeeping remains available.
    BudgetArchived = 42,
    /// The named token contract is not on the organization's approved-asset
    /// list. The canonical "asset not approved" code: consulted by the
    /// treasury whitelist, the budget's asset registry and the policy
    /// contract's per-policy asset whitelist alike (it also covers the value
    /// formerly reported as `AssetNotWhitelisted`).
    AssetNotAuthorized = 43,
    /// The budget's window has closed: the ledger timestamp is at or past
    /// `expires_at`, or the active period has lapsed. The budget no longer
    /// authorizes spend. Distinct from [`Error::BudgetNotActive`], which is
    /// the *not yet started* case.
    BudgetExpired = 44,
    /// BUDGET_NOT_ACTIVE: the budget has not started yet — the ledger
    /// timestamp is before the scheduled `start_at`/`window_start` — so
    /// nothing may be spent from it yet. The "not yet begun" counterpart to
    /// [`Error::BudgetExpired`] ("already over"): an off-chain consumer can
    /// tell an inactive window apart from a closed one and wait for the start
    /// instead of treating the envelope as gone. Mirrored exactly by
    /// [`BudgetError::BudgetNotActive`] (45).
    BudgetNotActive = 45,
    /// INVALID_TIME_WINDOW: a budget's time window is malformed — an expiry at
    /// or before the current ledger timestamp or before the start, a `Custom`
    /// period with a zero-second interval, or a deficit policy on a period that
    /// never recurs. Rejected before any budget state is written (Issue #503).
    /// Also reported when a spending-window record cannot be rolled over
    /// deterministically — a window end not representable as a ledger
    /// timestamp, or a negative window counter (Issue #495).
    InvalidTimeWindow = 46,
    /// INVALID_ROLLOVER_CONFIG: a budget rollover setting is invalid — a
    /// rollover percentage above 100%, or a recurring maximum that does not
    /// bound rollover. Rejected before any budget state is written.
    InvalidRolloverConfig = 47,
    /// BUDGET_OVERFLOW: checked arithmetic while funding, allocating, rolling
    /// over or consuming a budget left the representable `i128` range. No
    /// budget state is written and no value moves (Issue #463).
    BudgetOverflow = 48,
    /// BUDGET_LIMIT_EXCEEDED: a spend, transfer or consumption would breach the
    /// budget's effective ceiling (base limit plus rollover credit, minus any
    /// carried deficit). The whole spend is refused atomically (Issue #463).
    BudgetLimitExceeded = 49,

    // --- Wallet (50-55) ---
    /// The wallet is frozen by its guardian, so configuration changes are
    /// refused until it is thawed.
    WalletFrozen = 50,
    /// The wallet is archived — a terminal state. New configuration, role
    /// grants and spends are all refused.
    WalletArchived = 51,
    /// The wallet's circuit breaker is engaged, so every mutating path is
    /// refused. Read paths stay available.
    WalletPaused = 52,
    /// The record is in a state that cannot serve this request: a spend
    /// attempted while the wallet, budget or treasury is paused, a reentrancy
    /// lock is already held, an escrow has reached a terminal state, or an
    /// allowance has been revoked. Distinct from [`Error::Unauthorized`]: the
    /// caller may be perfectly entitled, the record simply cannot move right
    /// now.
    InvalidState = 53,
    /// RATE_LIMIT_EXCEEDED: an outbound transaction would exceed the wallet's
    /// configured rate limit (maximum outbound volume and/or transaction count
    /// within the active sliding window). Nothing moves; the spend may succeed
    /// once earlier activity ages out of the window.
    RateLimitExceeded = 54,
    /// UNAUTHORIZED_WALLET_ACCESS: the caller failed to provide valid
    /// authorization for a wallet mutating operation. This is distinct from
    /// [`Error::Unauthorized`] which covers role/ownership checks — this code
    /// indicates the caller did not authenticate at all (missing `require_auth`).
    UnauthorizedWalletAccess = 55,
    /// UNSUPPORTED_ASSET: the token contract has not been registered as a
    /// supported asset for this wallet. A wallet registers an asset the first
    /// time it takes custody of it (a successful `deposit`), and every outbound
    /// movement requires that registration — so a mis-typed or never-funded
    /// token is refused with this code instead of reading as a zero balance
    /// (Issue #496).
    UnsupportedAsset = 56,

    // --- Multisig / approvals (61-69, 70, 90-94) ---
    /// The accumulated approvals are below the configured threshold: too few
    /// distinct signers, a tally that has not reached the required quorum or
    /// majority, or a vote that has not yet collected enough weight for the
    /// action being attempted.
    ThresholdNotMet = 61,
    /// This caller has already signed or approved this record. A signature is
    /// recorded once, so a repeat is refused rather than counted twice.
    AlreadySigned = 62,
    /// The caller is not in the multisig's signer set (and, for a proposal, not
    /// in its approver allow-list), so their approval is not accepted.
    NotASigner = 63,
    /// The requested threshold is unusable: zero approvals, or more approvals
    /// than the signer set can ever supply. Rejected at configuration time,
    /// before a single vote is cast.
    InvalidThreshold = 64,
    /// INVALID_SIGNER_COUNT: the signer set is empty or exceeds the maximum
    /// allowed signers ([`MAX_SIGNERS`]). The multisig cannot operate with
    /// zero signers or more than the protocol cap.
    InvalidSignerCount = 65,
    /// The proposed signer set is larger than
    /// [`MAX_SIGNERS`](crate::constants::MAX_SIGNERS), the protocol cap that
    /// bounds the storage and iteration cost of a signer set.
    TooManySigners = 66,
    /// A sub-call within a batch failed; the entire batch reverted atomically.
    BatchCallFailed = 67,
    /// Batch nonce is not strictly greater than the last used nonce (replay).
    InvalidNonce = 68,
    /// A signer with zero (or otherwise invalid) voting weight was supplied.
    InvalidSignerWeight = 69,
    /// THRESHOLD_EXCEEDED: the configured threshold exceeds the total weight of
    /// the current signer set, making it impossible to reach quorum.
    ThresholdExceeded = 70,
    // 71-79: Proposal errors
    /// Accumulated approval weight is below the configured threshold.
    InsufficientWeight = 90,
    /// A timelocked action was executed before its delay elapsed. Reported by
    /// the multisig when a governance change runs ahead of its delay, and by
    /// the escrow (Issue #332) when a release attempt fires before the
    /// escrow's own release clock — the ledger timestamp is still short of the
    /// `cliff_time`, or on a linear schedule the requested amount exceeds what
    /// has vested so far. This is the distinct early-release code: the
    /// beneficiary-facing `withdraw` / `claim` paths report
    /// [`Error::TimeLockActive`] instead. (A dedicated new variant is not
    /// possible: this table is already at the 50-case spec limit.)
    TimelockNotExpired = 91,
    /// A caller without governance rights attempted to modify signers,
    /// weights or the threshold.
    UnauthorizedModification = 92,
    /// DUPLICATE_SIGNER: an attempt was made to add a signer that already
    /// exists in the signer set. Each address may appear only once.
    DuplicateSigner = 93,
    /// QUORUM_NOT_MET: the distinct, currently registered signers behind a
    /// vote carry less than the configured approval weight. Distinct from
    /// [`Error::ThresholdNotMet`] (an approval-count bar) and
    /// [`Error::InsufficientWeight`] (a cached-weight shortfall): this is the
    /// dedicated code for a verified quorum tally that fell short (Issue #459).
    QuorumNotMet = 94,

    // --- Proposal (71-79) ---
    /// The proposal's deadline has passed, so it can no longer be approved,
    /// executed or cancelled. Expiry is measured against the ledger timestamp,
    /// never wall-clock time.
    ProposalExpired = 71,
    /// The operation is not legal for the proposal's current state: approving
    /// or executing one that is already executed, cancelled or closed, or
    /// sweeping up a record that is not pending.
    InvalidProposalState = 72,
    /// `execute` was called before the proposal reached `Approved`: the
    /// threshold, the quorum and any prerequisite chain have not all been
    /// satisfied yet.
    ProposalNotApproved = 73,
    /// The caller is not in the approver allow-list configured for this
    /// proposal, so their approval is not counted.
    NotAnApprover = 74,
    /// The proposer attempted to cancel after the cancellation window (grace
    /// period) closed. Only the executor or governance may proceed from here.
    CancellationWindowClosed = 75,
    /// The proposal was defeated: its tally can no longer clear the quorum,
    /// majority and threshold bars, so it may not be approved or executed
    /// (Issue #497).
    ProposalDefeated = 76,
    /// A prerequisite proposal has not executed, so the dependent proposal may
    /// not execute yet.
    PrerequisiteNotMet = 78,
    /// A declared dependency would close a cycle in the dependency graph.
    CircularDependencyDetected = 79,

    // --- Escrow (80-82, 86-87) ---
    /// The ledger timestamp is at or past the escrow's deadline, so the
    /// beneficiary release path is closed and the funds are no longer
    /// releasable to the beneficiary.
    EscrowExpired = 80,
    /// The escrow's own release clock has not elapsed: the timestamp is still
    /// short of the `cliff_time`/`unlock_time`, or a linear schedule has not
    /// yet vested the requested amount. This is what the beneficiary-facing
    /// `withdraw`/`claim` paths report; the privileged early-release paths
    /// report [`Error::TimelockNotExpired`] instead.
    TimeLockActive = 81,
    /// A milestone is still inside its dispute grace period, so settlement is
    /// not final and the release is held until the window closes.
    GraceActive = 82,
    /// ESCROW_NOT_EXPIRED: a refund or reclaim was attempted before the
    /// escrow's deadline plus grace period elapsed. The escrow is still within
    /// its active settlement window.
    EscrowNotExpired = 86,
    /// ESCROW_ALREADY_SETTLED: a refund, reclaim, or release was attempted on
    /// an escrow that has already reached a terminal state (Released,
    /// Refunded, or Closed). No further value movement is permitted.
    EscrowAlreadySettled = 87,

    // --- Treasury (83-85, 88-89) ---
    /// A spend would breach a per-asset allowance: the treasury's per-agent
    /// withdrawal allowance or a policy's per-asset spending allowance.
    AllowanceExceeded = 83,
    /// The allowance has passed its `expires_at`, so the draw is refused. An
    /// expired allowance is never treated as a standing grant — it must be
    /// re-granted.
    AllowanceExpired = 84,
    /// The treasury's emergency circuit breaker is engaged
    /// (TREASURY_PAUSED): every outbound disbursement or transfer is refused
    /// with this code until the guardian or multisig unpauses it. Inbound
    /// deposits deliberately stay open so recovery funding can still arrive.
    TreasuryPaused = 85,
    /// ALLOCATION_LIMIT_EXCEEDED: a treasury sub-allocation would push the
    /// amount reserved for a category past its configured maximum, or would
    /// reserve more than the treasury's unreserved recorded balance can
    /// back (Issue #502). Nothing is reserved.
    AllocationLimitExceeded = 88,
    /// EMERGENCY_SWEEP_UNAUTHORIZED: an emergency sweep (or a change of the
    /// recovery address it pays) was attempted by an account that is neither
    /// the organization's multisig nor the treasury owner/admin permitted for
    /// that step (Issue #502). No funds move.
    EmergencySweepUnauthorized = 89,

    // --- Escrow continuation (95-99) ---
    /// UNAUTHORIZED_CANCELLATION: an emergency cancellation was attempted by an
    /// account that is neither the escrow's owner (sender), its arbiter, nor
    /// the contract admin acting for the organization's multisig (Issue #498).
    /// The escrow keeps its state and no funds move. Distinct from
    /// [`Error::Unauthorized`] so an off-chain monitor can tell a rejected
    /// emergency stop apart from an ordinary role failure.
    UnauthorizedCancellation = 95,

    // --- Budget rollover and window/total limits (96-99) ---
    /// BUDGET_ROLLOVER_EXCEEDED: a budget rollover would settle more periods
    /// than the protocol's bounded catch-up window permits, or would push the
    /// accumulated rollover credit past the effective cap in a single
    /// transition (Issue #447). No period is settled and no credit is written:
    /// the caller must narrow the gap or reconfigure the budget before trying
    /// again. Code 96 is the next free slot after the escrow continuation band
    /// and is never reused.
    BudgetRolloverExceeded = 96,
    /// BUDGET_DAILY_LIMIT_EXCEEDED: the spend would breach a *recurring
    /// window's* limit — a daily (or weekly/monthly/custom-cadence) allowance,
    /// or a per-asset limit that replenishes on its own window — rather than
    /// drain the envelope for good. Nothing is spent; the refusal may clear
    /// on its own at the next window boundary, so an agent's correct reaction
    /// is to wait for the reset rather than to treat the budget as gone.
    /// Distinct from [`Error::BudgetLimitExceeded`] (49), which stays the
    /// published generic ceiling-breach code, and from
    /// [`Error::BudgetTotalExceeded`] (98). Code 97 is the next free slot
    /// after the rollover code and is never reused.
    BudgetDailyLimitExceeded = 97,
    /// BUDGET_TOTAL_EXCEEDED: the spend would exhaust a budget that does not
    /// recur — a one-shot envelope with no window to replenish it — so the
    /// remaining allocation is gone until the owner funds or raises the
    /// limit. Nothing is spent. Distinct from
    /// [`Error::BudgetDailyLimitExceeded`] (97): this refusal does not clear
    /// with the passage of time. Code 98 is the next free slot and is never
    /// reused.
    BudgetTotalExceeded = 98,
    /// INVALID_ROLLOVER_PERIOD: rollover was enabled on a budget (or a
    /// per-asset limit) that has no recurring period to roll over into — a
    /// `Period::None` one-shot envelope, a `Custom` cadence whose
    /// interval was never supplied, or a per-asset limit with a zero-second
    /// window. Nothing is written. Distinct from
    /// [`Error::InvalidRolloverConfig`] (47), which reports a malformed
    /// rollover *setting* (percentage or cap) on a budget that does recur,
    /// and from [`Error::BudgetRolloverExceeded`] (96), which reports a
    /// rollover that would settle too much at once. Code 99 is the next free
    /// slot and is never reused.
    InvalidRolloverPeriod = 99,
}

impl Error {
    /// Every variant the protocol can report, in the order the enum declares
    /// them. The audit walks this list, so a variant added to (or removed from)
    /// the enum without a matching entry fails `error_code_table_is_frozen`.
    pub const ALL: [Error; 84] = [
        // --- Generic / lifecycle (1-6) ---
        Error::NotFound,
        Error::AlreadyExists,
        Error::Unauthorized,
        Error::InvalidInput,
        Error::NotInitialized,
        Error::AlreadyInitialized,
        // --- Value / arithmetic (10-12) ---
        Error::InsufficientFunds,
        Error::Overflow,
        Error::InvalidAmount,
        // --- Policy (20-29) ---
        Error::PolicyDenied,
        Error::EmergencyLock,
        Error::PolicyRecipientRestricted,
        Error::PolicyMerchantBlocked,
        Error::PolicyCategoryRestricted,
        Error::PolicyExpired,
        Error::PolicyUnauthorizedSigner,
        Error::VelocityLimitExceeded,
        Error::PolicyConstraintUnmet,
        Error::PolicyMaxAmountExceeded,
        // --- Registry (30-38) ---
        Error::RegistryFrozen,
        Error::ModuleDeprecated,
        Error::CircularUpgrade,
        Error::InvalidUpgradeAddress,
        Error::VersionNotMonotonic,
        Error::InvalidUpgradePath,
        Error::VersionAlreadyExists,
        Error::InvalidAddress,
        Error::ModuleAlreadyRegistered,
        Error::UnauthorizedUpgrade,
        // --- Budget (40-47) ---
        Error::BudgetExceeded,
        Error::BudgetFrozen,
        Error::BudgetArchived,
        Error::AssetNotAuthorized,
        Error::BudgetExpired,
        Error::BudgetNotActive,
        Error::InvalidTimeWindow,
        Error::InvalidRolloverConfig,
        // --- Budget continued (48-49) ---
        Error::BudgetOverflow,
        Error::BudgetLimitExceeded,
        // --- Wallet (50-56) ---
        Error::WalletFrozen,
        Error::WalletArchived,
        Error::WalletPaused,
        Error::InvalidState,
        Error::RateLimitExceeded,
        Error::UnauthorizedWalletAccess,
        Error::UnsupportedAsset,
        // --- Multisig / approvals (61-69, 70, 90-94) ---
        Error::ThresholdNotMet,
        Error::AlreadySigned,
        Error::NotASigner,
        Error::InvalidThreshold,
        Error::InvalidSignerCount,
        Error::TooManySigners,
        Error::BatchCallFailed,
        Error::InvalidNonce,
        Error::InvalidSignerWeight,
        Error::ThresholdExceeded,
        Error::InsufficientWeight,
        Error::TimelockNotExpired,
        Error::UnauthorizedModification,
        Error::DuplicateSigner,
        Error::QuorumNotMet,
        // --- Proposal (71-79) ---
        Error::ProposalExpired,
        Error::InvalidProposalState,
        Error::ProposalNotApproved,
        Error::NotAnApprover,
        Error::CancellationWindowClosed,
        Error::ProposalDefeated,
        Error::PrerequisiteNotMet,
        Error::CircularDependencyDetected,
        // --- Escrow + Treasury (80-89, in ascending code order) ---
        Error::EscrowExpired,
        Error::TimeLockActive,
        Error::GraceActive,
        Error::AllowanceExceeded,
        Error::AllowanceExpired,
        Error::TreasuryPaused,
        Error::EscrowNotExpired,
        Error::EscrowAlreadySettled,
        Error::AllocationLimitExceeded,
        Error::EmergencySweepUnauthorized,
        // --- Escrow continuation (95) ---
        Error::UnauthorizedCancellation,
        // --- Budget rollover and window/total limits (96-99) ---
        Error::BudgetRolloverExceeded,
        Error::BudgetDailyLimitExceeded,
        Error::BudgetTotalExceeded,
        Error::InvalidRolloverPeriod,
    ];

    /// The `u32` code this variant carries on the wire.
    ///
    /// Equivalent to the `#[repr(u32)]` discriminant and to the code embedded
    /// in the [`soroban_sdk::Error`] produced by `From<Error>`, so this is the
    /// exact value an off-chain consumer sees. Note that `0` is reserved: the
    /// host reports a contract error of `0` as "no error", so no variant may
    /// ever take that value.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// The canonical `UPPER_SNAKE_CASE` name for this variant — the identifier
    /// an off-chain consumer (the Astroid API, SDK and dashboard) keys its
    /// message catalogue off, alongside [`Error::code`].
    ///
    /// The name is a stable part of the published error contract, exactly like
    /// the number, and is held to the same rules: `UPPER_SNAKE_CASE`, and unique
    /// within the table. Both are enforced by the tests in
    /// `shared/src/test.rs`.
    ///
    /// The Rust variant keeps its `CamelCase` spelling on purpose. Renaming the
    /// variants would break every call site in the workspace, every downstream
    /// crate that imports `astroid_shared`, and the SDK's generated bindings,
    /// all to change a spelling no on-chain consumer can see. The wire name is
    /// the published contract; this is the single place it is written down.
    pub const fn wire_name(self) -> &'static str {
        match self {
            // --- Generic / lifecycle (1-6) ---
            Error::NotFound => "NOT_FOUND",
            Error::AlreadyExists => "ALREADY_EXISTS",
            Error::Unauthorized => "UNAUTHORIZED",
            Error::InvalidInput => "INVALID_INPUT",
            Error::NotInitialized => "NOT_INITIALIZED",
            Error::AlreadyInitialized => "ALREADY_INITIALIZED",
            // --- Value / arithmetic (10-12) ---
            Error::InsufficientFunds => "INSUFFICIENT_FUNDS",
            Error::Overflow => "OVERFLOW",
            Error::InvalidAmount => "INVALID_AMOUNT",
            // --- Policy (20-29) ---
            Error::PolicyDenied => "POLICY_DENIED",
            Error::EmergencyLock => "EMERGENCY_LOCK",
            Error::PolicyRecipientRestricted => "POLICY_RECIPIENT_RESTRICTED",
            Error::PolicyMerchantBlocked => "POLICY_MERCHANT_BLOCKED",
            Error::PolicyCategoryRestricted => "POLICY_CATEGORY_RESTRICTED",
            Error::PolicyExpired => "POLICY_EXPIRED",
            Error::PolicyUnauthorizedSigner => "POLICY_UNAUTHORIZED_SIGNER",
            Error::VelocityLimitExceeded => "VELOCITY_LIMIT_EXCEEDED",
            Error::PolicyConstraintUnmet => "POLICY_CONSTRAINT_UNMET",
            Error::PolicyMaxAmountExceeded => "POLICY_MAX_AMOUNT_EXCEEDED",
            // --- Registry (30-39) ---
            Error::RegistryFrozen => "REGISTRY_FROZEN",
            Error::ModuleDeprecated => "MODULE_DEPRECATED",
            Error::CircularUpgrade => "CIRCULAR_UPGRADE",
            Error::InvalidUpgradeAddress => "INVALID_UPGRADE_ADDRESS",
            Error::VersionNotMonotonic => "VERSION_NOT_MONOTONIC",
            Error::InvalidUpgradePath => "INVALID_UPGRADE_PATH",
            Error::VersionAlreadyExists => "VERSION_ALREADY_EXISTS",
            Error::InvalidAddress => "INVALID_ADDRESS",
            Error::ModuleAlreadyRegistered => "MODULE_ALREADY_REGISTERED",
            Error::UnauthorizedUpgrade => "UNAUTHORIZED_UPGRADE",
            // --- Budget (40-47) ---
            Error::BudgetExceeded => "BUDGET_EXCEEDED",
            Error::BudgetFrozen => "BUDGET_FROZEN",
            Error::BudgetArchived => "BUDGET_ARCHIVED",
            Error::AssetNotAuthorized => "ASSET_NOT_AUTHORIZED",
            Error::BudgetExpired => "BUDGET_EXPIRED",
            Error::BudgetNotActive => "BUDGET_NOT_ACTIVE",
            Error::InvalidTimeWindow => "INVALID_TIME_WINDOW",
            Error::InvalidRolloverConfig => "INVALID_ROLLOVER_CONFIG",
            // --- Budget continued (48-49) ---
            Error::BudgetOverflow => "BUDGET_OVERFLOW",
            Error::BudgetLimitExceeded => "BUDGET_LIMIT_EXCEEDED",
            // --- Wallet (50-55) ---
            Error::WalletFrozen => "WALLET_FROZEN",
            Error::WalletArchived => "WALLET_ARCHIVED",
            Error::WalletPaused => "WALLET_PAUSED",
            Error::InvalidState => "INVALID_STATE",
            Error::RateLimitExceeded => "RATE_LIMIT_EXCEEDED",
            Error::UnauthorizedWalletAccess => "UNAUTHORIZED_WALLET_ACCESS",
            Error::UnsupportedAsset => "UNSUPPORTED_ASSET",
            // --- Multisig / approvals (61-69, 70, 90-94) ---
            Error::ThresholdNotMet => "THRESHOLD_NOT_MET",
            Error::AlreadySigned => "ALREADY_SIGNED",
            Error::NotASigner => "NOT_A_SIGNER",
            Error::InvalidThreshold => "INVALID_THRESHOLD",
            Error::InvalidSignerCount => "INVALID_SIGNER_COUNT",
            Error::TooManySigners => "TOO_MANY_SIGNERS",
            Error::BatchCallFailed => "BATCH_CALL_FAILED",
            Error::InvalidNonce => "INVALID_NONCE",
            Error::InvalidSignerWeight => "INVALID_SIGNER_WEIGHT",
            Error::ThresholdExceeded => "THRESHOLD_EXCEEDED",
            Error::InsufficientWeight => "INSUFFICIENT_WEIGHT",
            Error::TimelockNotExpired => "TIMELOCK_NOT_EXPIRED",
            Error::UnauthorizedModification => "UNAUTHORIZED_MODIFICATION",
            Error::DuplicateSigner => "DUPLICATE_SIGNER",
            Error::QuorumNotMet => "QUORUM_NOT_MET",
            // --- Proposal (71-79) ---
            Error::ProposalExpired => "PROPOSAL_EXPIRED",
            Error::InvalidProposalState => "INVALID_PROPOSAL_STATE",
            Error::ProposalNotApproved => "PROPOSAL_NOT_APPROVED",
            Error::NotAnApprover => "NOT_AN_APPROVER",
            Error::CancellationWindowClosed => "CANCELLATION_WINDOW_CLOSED",
            Error::PrerequisiteNotMet => "PREREQUISITE_NOT_MET",
            Error::CircularDependencyDetected => "CIRCULAR_DEPENDENCY_DETECTED",
            Error::ProposalDefeated => "PROPOSAL_DEFEATED",
            // --- Escrow (80-82, 86-87) ---
            Error::EscrowExpired => "ESCROW_EXPIRED",
            Error::TimeLockActive => "TIME_LOCK_ACTIVE",
            Error::GraceActive => "GRACE_ACTIVE",
            Error::EscrowNotExpired => "ESCROW_NOT_EXPIRED",
            Error::EscrowAlreadySettled => "ESCROW_ALREADY_SETTLED",
            // --- Treasury (83-85) ---
            Error::AllowanceExceeded => "ALLOWANCE_EXCEEDED",
            Error::AllowanceExpired => "ALLOWANCE_EXPIRED",
            Error::TreasuryPaused => "TREASURY_PAUSED",
            Error::AllocationLimitExceeded => "ALLOCATION_LIMIT_EXCEEDED",
            Error::EmergencySweepUnauthorized => "EMERGENCY_SWEEP_UNAUTHORIZED",
            // --- Escrow continuation (95-99) ---
            Error::UnauthorizedCancellation => "UNAUTHORIZED_CANCELLATION",
            // --- Budget rollover and window/total limits (96-99) ---
            Error::BudgetRolloverExceeded => "BUDGET_ROLLOVER_EXCEEDED",
            Error::BudgetDailyLimitExceeded => "BUDGET_DAILY_LIMIT_EXCEEDED",
            Error::BudgetTotalExceeded => "BUDGET_TOTAL_EXCEEDED",
            Error::InvalidRolloverPeriod => "INVALID_ROLLOVER_PERIOD",
        }
    }
}

impl Error {
    /// The "escrow is still time-locked" error demanded by issue #315,
    /// published as a named alias of [`Error::TimelockNotExpired`].
    ///
    /// The shared error table sits at Soroban's 50-case spec limit, so a
    /// second enum variant cannot be minted without renumbering published
    /// codes — a breaking ABI change. The alias instead gives the escrow's
    /// premature-release refusals the name the issue specifies (`EscrowLocked`)
    /// while staying bit-identical on the wire: `Error::EscrowLocked as u32 ==
    /// Error::TimelockNotExpired as u32 == 91` (`TIMELOCK_NOT_EXPIRED`), and
    /// the two compare equal. Every early-release gate in `astroid-escrow`
    /// returns this constant; no numeric value changed.
    ///
    /// Deliberately *not* listed in [`Error::ALL`]: that table enumerates the
    /// protocol's distinct codes, and an alias adds a name, not a code — an
    /// entry would also trip the uniqueness audit, which forbids two variants
    /// sharing a discriminant.
    #[allow(non_upper_case_globals)]
    pub const EscrowLocked: Error = Error::TimelockNotExpired;

    /// BUDGET_NOT_FOUND (Issue #503): the budget contract's name for "no
    /// budget exists for this id". A named alias of [`Error::NotFound`], so
    /// the wire code (1) every existing consumer decodes is unchanged.
    #[allow(non_upper_case_globals)]
    pub const BudgetNotFound: Error = Error::NotFound;

    /// EXCEEDED_SPEND_LIMIT (Issue #503): the budget contract's name for a
    /// spend that would breach the per-asset limit or the period ceiling. A
    /// named alias of [`Error::BudgetExceeded`] (40); no code changed.
    #[allow(non_upper_case_globals)]
    pub const ExceededSpendLimit: Error = Error::BudgetExceeded;

    /// SPENDING_LIMIT_EXCEEDED (Issue #583): the shared name for a spend that
    /// would breach a budget's spending limit. A named alias of
    /// [`Error::BudgetExceeded`] (40), so the code every existing consumer
    /// decodes is unchanged. Its counterpart for a lapsed window is the
    /// [`Error::BudgetExpired`] variant (44).
    #[allow(non_upper_case_globals)]
    pub const SpendingLimitExceeded: Error = Error::BudgetExceeded;

    /// INVALID_ALLOCATION (Issue #519): an allocation is malformed — a
    /// non-positive amount, an unregistered destination, or a split that does
    /// not add up. A named alias of [`Error::InvalidInput`] (4), so both budget
    /// and wallet integrations can report the deterministic code the issue
    /// names without adding a new variant to the 50-case error table.
    #[allow(non_upper_case_globals)]
    pub const InvalidAllocation: Error = Error::InvalidInput;

    /// BUDGET_OVERFLOW (Issue #463): the budget contract's name for checked
    /// arithmetic leaving the representable range. Published as the canonical
    /// [`Error::BudgetOverflow`] (48) so both `BudgetError` and `Error` callers
    /// decode the same explicit code.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_OVERFLOW: Error = Error::BudgetOverflow;

    /// BUDGET_LIMIT_EXCEEDED (Issue #463): the budget contract's name for an
    /// effective-ceiling breach. The same code as [`Error::BudgetLimitExceeded`]
    /// (49); it is not an alias of the older generic `BudgetExceeded` (40), so a
    /// consumer can tell a dedicated limit failure from a generic budget refusal.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_LIMIT_EXCEEDED: Error = Error::BudgetLimitExceeded;

    /// BUDGET_ROLLOVER_EXCEEDED (Issue #447): a rollover would settle more
    /// periods than the catch-up window allows, or would push the accumulated
    /// credit past the effective cap in one transition. Published as the
    /// canonical [`Error::BudgetRolloverExceeded`] (96) so both error tables and
    /// off-chain consumers decode the same explicit code.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_ROLLOVER_EXCEEDED: Error = Error::BudgetRolloverExceeded;

    /// BUDGET_NOT_ACTIVE: explicit name for [`Error::BudgetNotActive`] (45),
    /// the scheduled-start denial. Mirrors
    /// [`BudgetError::BUDGET_NOT_ACTIVE`] exactly.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_NOT_ACTIVE: Error = Error::BudgetNotActive;

    /// BUDGET_DAILY_LIMIT_EXCEEDED: explicit name for
    /// [`Error::BudgetDailyLimitExceeded`] (97), the recurring-window breach
    /// that clears at the next boundary. Mirrors
    /// [`BudgetError::BUDGET_DAILY_LIMIT_EXCEEDED`] exactly.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_DAILY_LIMIT_EXCEEDED: Error = Error::BudgetDailyLimitExceeded;

    /// BUDGET_TOTAL_EXCEEDED: explicit name for
    /// [`Error::BudgetTotalExceeded`] (98), the one-shot envelope's absolute
    /// depletion. Mirrors [`BudgetError::BUDGET_TOTAL_EXCEEDED`] exactly.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_TOTAL_EXCEEDED: Error = Error::BudgetTotalExceeded;

    /// BUDGET_EXCEEDED (Issue #455): named constant for [`Error::BudgetLimitExceeded`] (49).
    #[allow(non_upper_case_globals)]
    pub const BUDGET_EXCEEDED: Error = Error::BudgetLimitExceeded;

    /// INVALID_PERIOD (Issue #455): named constant for an invalid or non-recurring period.
    #[allow(non_upper_case_globals)]
    pub const INVALID_PERIOD: Error = Error::InvalidTimeWindow;

    /// BUDGET_PERIOD_INVALID (Issue #682): named constant for a malformed or
    /// unrepresentable budget rollover period (such as a zero-second custom
    /// interval or a timestamp boundary overflow). Alias of
    /// [`Error::InvalidTimeWindow`] (code 46).
    #[allow(non_upper_case_globals)]
    pub const BUDGET_PERIOD_INVALID: Error = Error::InvalidTimeWindow;

    /// PERIOD_NOT_ELAPSED (Issue #455): named constant when a periodic reset or rollover
    /// is attempted before the window has elapsed.
    #[allow(non_upper_case_globals)]
    pub const PERIOD_NOT_ELAPSED: Error = Error::TimelockNotExpired;

    /// POLICY_DENIED (Issue #456): named constant for [`Error::PolicyDenied`] (20).
    #[allow(non_upper_case_globals)]
    pub const POLICY_DENIED: Error = Error::PolicyDenied;

    /// UNAUTHORIZED_PRINCIPAL (Issue #456): named constant for an unauthorized principal
    /// or non-owner attempting a mutating policy update.
    #[allow(non_upper_case_globals)]
    pub const UNAUTHORIZED_PRINCIPAL: Error = Error::Unauthorized;

    /// ESCROW_EXPIRED (Issue #458): named constant for [`Error::EscrowExpired`] (80).
    #[allow(non_upper_case_globals)]
    pub const ESCROW_EXPIRED: Error = Error::EscrowExpired;

    /// ESCROW_NOT_EXPIRED (Issue #458): named constant for [`Error::EscrowNotExpired`] (86).
    #[allow(non_upper_case_globals)]
    pub const ESCROW_NOT_EXPIRED: Error = Error::EscrowNotExpired;

    /// DUPLICATE_VOTE (Issue #648): the multi-sig vote path's name for "this
    /// approver already voted on this proposal". A named alias of
    /// [`Error::AlreadySigned`], so the wire code is unchanged. The `Error`
    /// enum is at Soroban's 50-case limit, so this adds a name, not a code.
    #[allow(non_upper_case_globals)]
    pub const DuplicateVote: Error = Error::AlreadySigned;

    /// PROPOSAL_EXPIRED_ERROR (Issue #648): the multi-sig vote/execute path's
    /// name for "the proposal's deadline has passed". A named alias of
    /// [`Error::ProposalExpired`], so the wire code is unchanged.
    #[allow(non_upper_case_globals)]
    pub const ProposalExpiredError: Error = Error::ProposalExpired;
    /// ESCROW_NOT_READY (Issue #617): named constant for the beneficiary-facing
    /// "claim/refund attempted before the release clock matured" refusal. A
    /// named alias of [`Error::TimeLockActive`] (81) — the exact code `claim`
    /// and `refund` already return for a premature call — so the wire value
    /// every existing consumer decodes is unchanged.
    #[allow(non_upper_case_globals)]
    pub const ESCROW_NOT_READY: Error = Error::TimeLockActive;

    /// ESCROW_ALREADY_CLAIMED (Issue #655): named constant for an attempt to
    /// settle an escrow that already reached a terminal state (released,
    /// claimed or refunded). A named alias of [`Error::EscrowAlreadySettled`]
    /// (87), so the wire code every existing consumer decodes is unchanged.
    #[allow(non_upper_case_globals)]
    pub const ESCROW_ALREADY_CLAIMED: Error = Error::EscrowAlreadySettled;

    /// INVALID_RELEASE_CONDITION (Issue #655): named constant for a release
    /// condition whose participant set or approval threshold is invalid. A
    /// named alias of [`Error::InvalidThreshold`] (64); no code changed.
    #[allow(non_upper_case_globals)]
    pub const INVALID_RELEASE_CONDITION: Error = Error::InvalidThreshold;

    /// QUORUM_NOT_MET (Issue #459): the multisig's name for a verified quorum
    /// tally below the configured weight threshold. The explicit code is
    /// [`Error::QuorumNotMet`] (94), distinct from `THRESHOLD_NOT_MET` (61) and
    /// `INSUFFICIENT_WEIGHT` (90).
    #[allow(non_upper_case_globals)]
    pub const QUORUM_NOT_MET: Error = Error::QuorumNotMet;

    /// VELOCITY_EXCEEDED (Issue #588): named constant for
    /// [`Error::VelocityLimitExceeded`] (27), returned when an agent's rolling
    /// spending velocity breaches the wallet's configured guardrail.
    #[allow(non_upper_case_globals)]
    pub const VelocityExceeded: Error = Error::VelocityLimitExceeded;

    /// INVALID_POLICY_LIMIT (Issue #764): named constant for a malformed
    /// policy spending limit or threshold — a negative value where the
    /// policy requires a non-negative one (`Policy::max_amount`, a
    /// per-`(policy, asset)` allowance limit, or an agent per-transaction or
    /// daily spend cap). A named alias of [`Error::InvalidAmount`] (12), so
    /// the wire code every existing consumer already decodes for a rejected
    /// policy parameter is unchanged.
    #[allow(non_upper_case_globals)]
    pub const INVALID_POLICY_LIMIT: Error = Error::InvalidAmount;

    /// EXPIRED_POLICY (Issue #764): named constant for a policy whose
    /// configured expiry has passed, so it refuses every spend. A named
    /// alias of [`Error::PolicyExpired`] (25); no code changed.
    #[allow(non_upper_case_globals)]
    pub const EXPIRED_POLICY: Error = Error::PolicyExpired;

    /// BUDGET_WINDOW_EXPIRED (Issue #776): the budget contract's deterministic
    /// name for a spend attempted after the active time window has closed
    /// (`now >= expires_at`). A named alias of [`Error::BudgetExpired`] (44),
    /// so the wire code every existing consumer decodes is unchanged — the
    /// shared error table sits at Soroban's 50-case spec limit, so no new
    /// discriminant is minted for a case the table already covers exactly.
    #[allow(non_upper_case_globals)]
    pub const BudgetWindowExpired: Error = Error::BudgetExpired;

    /// BUDGET_ROLLOVER_NOT_ALLOWED (Issue #644): named constant for enabling
    /// rollover on a budget whose period never recurs, so there is no next
    /// window to roll into. A named alias of [`Error::InvalidRolloverPeriod`]
    /// (99); no new discriminant is minted and no wire code changes.
    #[allow(non_upper_case_globals)]
    pub const BudgetRolloverNotAllowed: Error = Error::InvalidRolloverPeriod;

    /// BUDGET_RESET_BOUNDS_EXCEEDED (Issue #644): named constant for a reset
    /// attempted outside the budget's permitted time window (`now >=
    /// expires_at`). A named alias of [`Error::BudgetExpired`] (44); no new
    /// discriminant is minted and no wire code changes.
    #[allow(non_upper_case_globals)]
    pub const BudgetResetBoundsExceeded: Error = Error::BudgetExpired;

    /// BUDGET_WINDOW_NOT_STARTED (Issue #776): the budget contract's
    /// deterministic name for a spend attempted before the scheduled window
    /// has begun (`now < start_at`). A named alias of [`Error::BudgetNotActive`]
    /// (45); the "not yet begun" counterpart to [`Error::BudgetWindowExpired`].
    #[allow(non_upper_case_globals)]
    pub const BudgetWindowNotStarted: Error = Error::BudgetNotActive;
}

/// Budget spend errors, kept separate from the protocol-wide error enum so
/// budget-specific timing and window errors do not crowd the canonical table.
/// Every code mirrors its [`Error`] counterpart exactly, including 45 — the
/// scheduled-start denial, which now also has a canonical variant — and the
/// window/total limit splits at 97/98.
///
/// This table backs the budget's public spend-decision entrypoints
/// (`check_and_record_spend`, `check_and_record_batch_spend` and `consume`)
/// and the private `require_started` guard. Every variant except
/// [`BudgetError::BudgetExceeded`] and [`BudgetError::BudgetNotActive`] is
/// reached through [`From<Error>`], so the generic refusals the budget's
/// shared helpers produce keep the exact wire value an off-chain consumer
/// already decodes.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum BudgetError {
    /// No budget record exists for the requested id. Wire-compatible with
    /// [`Error::NotFound`], so a consumer's existing handler still matches.
    NotFound = 1,
    /// The caller is not the budget's owner/controller and did not authorize
    /// the spend. Wire-compatible with [`Error::Unauthorized`].
    Unauthorized = 3,
    /// An argument failed validation. This is also where
    /// [`Error::InvalidState`] and any failure the [`From<Error>`] conversion
    /// does not name specifically land, so a budget refusal reported as
    /// `InvalidInput` means "malformed argument, or a state failure with no
    /// budget-specific code".
    InvalidInput = 4,
    /// A checked arithmetic step left the representable range while accumulating
    /// the spend, so the new total cannot be encoded. Wire-compatible with
    /// [`Error::Overflow`].
    Overflow = 11,
    /// The requested spend is not strictly positive. Rejected before the
    /// budget's utilization is touched. Wire-compatible with
    /// [`Error::InvalidAmount`].
    InvalidAmount = 12,
    /// The spend would breach the budget: the per-asset limit for this token,
    /// or the aggregate ceiling for the period after rollover and deficit
    /// carry-forward are applied. Nothing is spent.
    BudgetExceeded = 40,
    /// The budget is frozen, so no spend is permitted while the freeze holds.
    /// Wire-compatible with [`Error::BudgetFrozen`].
    BudgetFrozen = 41,
    /// The budget is archived and terminal: it can no longer be spent. Also
    /// reported when a lifecycle guard finds the budget archived. Wire-
    /// compatible with [`Error::BudgetArchived`].
    BudgetArchived = 42,
    /// The token has no per-asset budget record, i.e. it is not an approved
    /// spendable asset for this budget. Wire-compatible with
    /// [`Error::AssetNotAuthorized`].
    AssetNotAuthorized = 43,
    /// The budget's window has closed: the ledger timestamp is at or past
    /// `expires_at`. Wire-compatible with [`Error::BudgetExpired`].
    BudgetExpired = 44,
    /// BUDGET_NOT_ACTIVE: the budget has not started yet — the ledger timestamp
    /// is before `starts_at` — so nothing may be spent. The "not yet begun"
    /// counterpart to [`BudgetError::BudgetExpired`] ("already over"). Mirrors
    /// the canonical [`Error::BudgetNotActive`] (45) exactly, so a consumer
    /// can tell an inactive window from a closed one in either table.
    BudgetNotActive = 45,
    /// INVALID_TIME_WINDOW: the budget's time window is malformed (expiry not
    /// after now/start, zero-length custom interval, or a deficit policy on a
    /// non-recurring period). Wire-compatible with [`Error::InvalidTimeWindow`].
    InvalidTimeWindow = 46,
    /// INVALID_ROLLOVER_CONFIG: a rollover percentage is above 100% or a
    /// recurring maximum does not bound rollover. Wire-compatible with
    /// [`Error::InvalidRolloverConfig`].
    InvalidRolloverConfig = 47,
    /// BUDGET_OVERFLOW: checked budget arithmetic left the `i128` range. Mirrors
    /// [`Error::BudgetOverflow`] (48) exactly (Issue #463).
    BudgetOverflow = 48,
    /// BUDGET_LIMIT_EXCEEDED: the spend would breach the effective ceiling.
    /// Mirrors [`Error::BudgetLimitExceeded`] (49) exactly (Issue #463).
    BudgetLimitExceeded = 49,
    /// BUDGET_ROLLOVER_EXCEEDED: a rollover would settle an unreasonable number
    /// of periods or would carry more credit than the effective cap permits in
    /// one transition (Issue #447). Mirrors [`Error::BudgetRolloverExceeded`]
    /// (96) exactly; 96 is the next free slot after the escrow continuation band.
    BudgetRolloverExceeded = 96,
    /// BUDGET_DAILY_LIMIT_EXCEEDED: the spend would breach a recurring window's
    /// limit — a daily/weekly/monthly/custom-cadence allowance, or a per-asset
    /// limit that replenishes on its own window. The refusal clears at the
    /// next boundary, so an agent should wait for the reset rather than treat
    /// the envelope as gone. Mirrors [`Error::BudgetDailyLimitExceeded`] (97)
    /// exactly. Distinct from [`BudgetError::BudgetLimitExceeded`] (49), the
    /// published generic ceiling-breach code, and from
    /// [`BudgetError::BudgetTotalExceeded`] (98).
    BudgetDailyLimitExceeded = 97,
    /// BUDGET_TOTAL_EXCEEDED: the spend would exhaust a budget that does not
    /// recur — a one-shot envelope with no window to replenish it — so the
    /// remaining allocation is gone until the owner funds or raises the limit.
    /// Mirrors [`Error::BudgetTotalExceeded`] (98) exactly. Distinct from
    /// [`BudgetError::BudgetDailyLimitExceeded`] (97): this refusal does not
    /// clear with the passage of time.
    BudgetTotalExceeded = 98,
    /// INVALID_ROLLOVER_PERIOD: rollover was enabled on a budget or per-asset
    /// limit that never recurs, so there is no next period to carry unspent
    /// allowance into. Mirrors [`Error::InvalidRolloverPeriod`] (99) exactly.
    InvalidRolloverPeriod = 99,
}

impl BudgetError {
    /// Every variant the budget spend table can report, in the order the enum
    /// declares them. The audit walks this list, so a variant added to (or
    /// removed from) the enum without a matching entry fails
    /// `budget_error_table_is_frozen`.
    pub const ALL: [BudgetError; 19] = [
        BudgetError::NotFound,
        BudgetError::Unauthorized,
        BudgetError::InvalidInput,
        BudgetError::Overflow,
        BudgetError::InvalidAmount,
        BudgetError::BudgetExceeded,
        BudgetError::BudgetFrozen,
        BudgetError::BudgetArchived,
        BudgetError::AssetNotAuthorized,
        BudgetError::BudgetExpired,
        BudgetError::BudgetNotActive,
        BudgetError::InvalidTimeWindow,
        BudgetError::InvalidRolloverConfig,
        BudgetError::BudgetOverflow,
        BudgetError::BudgetLimitExceeded,
        BudgetError::BudgetRolloverExceeded,
        BudgetError::BudgetDailyLimitExceeded,
        BudgetError::BudgetTotalExceeded,
        BudgetError::InvalidRolloverPeriod,
    ];

    /// The `u32` code this variant carries on the wire, identical to the value
    /// an off-chain consumer reads from a failed transaction. As in [`Error`],
    /// `0` is reserved and may not be used.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// The canonical `UPPER_SNAKE_CASE` name for this variant, held to the same
    /// rules as [`Error::wire_name`]. The ten mirrored variants deliberately
    /// share their canonical name with [`Error`], because they share its number:
    /// one off-chain catalogue covers both tables.
    pub const fn wire_name(self) -> &'static str {
        match self {
            BudgetError::NotFound => "NOT_FOUND",
            BudgetError::Unauthorized => "UNAUTHORIZED",
            BudgetError::InvalidInput => "INVALID_INPUT",
            BudgetError::Overflow => "OVERFLOW",
            BudgetError::InvalidAmount => "INVALID_AMOUNT",
            BudgetError::BudgetExceeded => "BUDGET_EXCEEDED",
            BudgetError::BudgetFrozen => "BUDGET_FROZEN",
            BudgetError::BudgetArchived => "BUDGET_ARCHIVED",
            BudgetError::AssetNotAuthorized => "ASSET_NOT_AUTHORIZED",
            BudgetError::BudgetExpired => "BUDGET_EXPIRED",
            BudgetError::BudgetNotActive => "BUDGET_NOT_ACTIVE",
            BudgetError::InvalidTimeWindow => "INVALID_TIME_WINDOW",
            BudgetError::InvalidRolloverConfig => "INVALID_ROLLOVER_CONFIG",
            BudgetError::BudgetOverflow => "BUDGET_OVERFLOW",
            BudgetError::BudgetLimitExceeded => "BUDGET_LIMIT_EXCEEDED",
            BudgetError::BudgetRolloverExceeded => "BUDGET_ROLLOVER_EXCEEDED",
            BudgetError::BudgetDailyLimitExceeded => "BUDGET_DAILY_LIMIT_EXCEEDED",
            BudgetError::BudgetTotalExceeded => "BUDGET_TOTAL_EXCEEDED",
            BudgetError::InvalidRolloverPeriod => "INVALID_ROLLOVER_PERIOD",
        }
    }

    /// BUDGET_NOT_FOUND (Issue #503): named alias of
    /// [`BudgetError::NotFound`] (code 1) for the budget spend table.
    #[allow(non_upper_case_globals)]
    pub const BudgetNotFound: BudgetError = BudgetError::NotFound;

    /// EXCEEDED_SPEND_LIMIT (Issue #503): named alias of
    /// [`BudgetError::BudgetExceeded`] (code 40) for the budget spend table.
    #[allow(non_upper_case_globals)]
    pub const ExceededSpendLimit: BudgetError = BudgetError::BudgetExceeded;

    /// SPENDING_LIMIT_EXCEEDED (Issue #583): named alias of
    /// [`BudgetError::BudgetExceeded`] (code 40), matching
    /// [`Error::SpendingLimitExceeded`].
    #[allow(non_upper_case_globals)]
    pub const SpendingLimitExceeded: BudgetError = BudgetError::BudgetExceeded;

    /// INVALID_ALLOCATION (Issue #519): named alias of
    /// [`BudgetError::InvalidInput`] (code 4). Keeps the budget and wallet
    /// error tables in step on the same wire code.
    #[allow(non_upper_case_globals)]
    pub const InvalidAllocation: BudgetError = BudgetError::InvalidInput;

    /// BUDGET_OVERFLOW (Issue #463): explicit name for [`BudgetError::BudgetOverflow`].
    #[allow(non_upper_case_globals)]
    pub const BUDGET_OVERFLOW: BudgetError = BudgetError::BudgetOverflow;

    /// BUDGET_LIMIT_EXCEEDED (Issue #463): explicit name for
    /// [`BudgetError::BudgetLimitExceeded`].
    #[allow(non_upper_case_globals)]
    pub const BUDGET_LIMIT_EXCEEDED: BudgetError = BudgetError::BudgetLimitExceeded;

    /// BUDGET_ROLLOVER_EXCEEDED (Issue #447): explicit name for
    /// [`BudgetError::BudgetRolloverExceeded`].
    #[allow(non_upper_case_globals)]
    pub const BUDGET_ROLLOVER_EXCEEDED: BudgetError = BudgetError::BudgetRolloverExceeded;

    /// BUDGET_NOT_ACTIVE: explicit name for [`BudgetError::BudgetNotActive`]
    /// (45), the scheduled-start denial.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_NOT_ACTIVE: BudgetError = BudgetError::BudgetNotActive;

    /// BUDGET_DAILY_LIMIT_EXCEEDED: explicit name for
    /// [`BudgetError::BudgetDailyLimitExceeded`] (97), the recurring-window
    /// breach that clears at the next boundary.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_DAILY_LIMIT_EXCEEDED: BudgetError = BudgetError::BudgetDailyLimitExceeded;

    /// BUDGET_TOTAL_EXCEEDED: explicit name for
    /// [`BudgetError::BudgetTotalExceeded`] (98), the one-shot envelope's
    /// absolute depletion.
    #[allow(non_upper_case_globals)]
    pub const BUDGET_TOTAL_EXCEEDED: BudgetError = BudgetError::BudgetTotalExceeded;

    /// BUDGET_EXCEEDED (Issue #455): named constant for [`BudgetError::BudgetLimitExceeded`].
    #[allow(non_upper_case_globals)]
    pub const BUDGET_EXCEEDED: BudgetError = BudgetError::BudgetLimitExceeded;

    /// BUDGET_WINDOW_EXPIRED (Issue #776): named alias of
    /// [`BudgetError::BudgetExpired`] (code 44) for the budget spend table,
    /// matching [`Error::BudgetWindowExpired`] on the same wire code.
    #[allow(non_upper_case_globals)]
    pub const BudgetWindowExpired: BudgetError = BudgetError::BudgetExpired;

    /// BUDGET_WINDOW_NOT_STARTED (Issue #776): named alias of
    /// [`BudgetError::BudgetNotActive`] (code 45) for the budget spend table,
    /// matching [`Error::BudgetWindowNotStarted`] on the same wire code.
    #[allow(non_upper_case_globals)]
    pub const BudgetWindowNotStarted: BudgetError = BudgetError::BudgetNotActive;

    /// INVALID_PERIOD (Issue #455): named constant for an invalid or non-recurring period.
    #[allow(non_upper_case_globals)]
    pub const INVALID_PERIOD: BudgetError = BudgetError::InvalidTimeWindow;

    /// BUDGET_PERIOD_INVALID (Issue #682): named constant for a malformed or
    /// unrepresentable budget rollover period. Mirrors
    /// [`Error::BUDGET_PERIOD_INVALID`] (code 46).
    #[allow(non_upper_case_globals)]
    pub const BUDGET_PERIOD_INVALID: BudgetError = BudgetError::InvalidTimeWindow;

    /// PERIOD_NOT_ELAPSED (Issue #455): named constant when a periodic reset or rollover
    /// is attempted before the window has elapsed.
    #[allow(non_upper_case_globals)]
    pub const PERIOD_NOT_ELAPSED: BudgetError = BudgetError::InvalidInput;
}

/// Every code the budget-specific [`BudgetError`] table can report, in
/// declaration order. Kept as a literal so a renumber or a reissued slot is
/// caught by `budget_error_codes_are_frozen_and_unique` rather than passing
/// silently.
pub const BUDGET_ERROR_CODES: [u32; 19] = [
    1, 3, 4, 11, 12, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 96, 97, 98, 99,
];

impl From<Error> for BudgetError {
    fn from(error: Error) -> Self {
        match error {
            Error::NotFound => Self::NotFound,
            Error::Unauthorized => Self::Unauthorized,
            Error::InvalidInput => Self::InvalidInput,
            Error::Overflow => Self::Overflow,
            Error::InvalidAmount => Self::InvalidAmount,
            Error::BudgetExceeded => Self::BudgetExceeded,
            Error::BudgetFrozen => Self::BudgetFrozen,
            Error::BudgetArchived => Self::BudgetArchived,
            Error::AssetNotAuthorized => Self::AssetNotAuthorized,
            Error::BudgetExpired => Self::BudgetExpired,
            Error::BudgetNotActive => Self::BudgetNotActive,
            Error::InvalidTimeWindow => Self::InvalidTimeWindow,
            Error::InvalidRolloverConfig => Self::InvalidRolloverConfig,
            Error::BudgetOverflow => Self::BudgetOverflow,
            Error::BudgetLimitExceeded => Self::BudgetLimitExceeded,
            Error::BudgetRolloverExceeded => Self::BudgetRolloverExceeded,
            Error::BudgetDailyLimitExceeded => Self::BudgetDailyLimitExceeded,
            Error::BudgetTotalExceeded => Self::BudgetTotalExceeded,
            Error::InvalidRolloverPeriod => Self::InvalidRolloverPeriod,
            Error::InvalidState => Self::InvalidInput,
            _ => Self::InvalidInput,
        }
    }
}

impl From<BudgetError> for Error {
    fn from(error: BudgetError) -> Self {
        match error {
            BudgetError::NotFound => Self::NotFound,
            BudgetError::Unauthorized => Self::Unauthorized,
            BudgetError::InvalidInput => Self::InvalidInput,
            BudgetError::Overflow => Self::Overflow,
            BudgetError::InvalidAmount => Self::InvalidAmount,
            BudgetError::BudgetExceeded => Self::BudgetExceeded,
            BudgetError::BudgetFrozen => Self::BudgetFrozen,
            BudgetError::BudgetArchived => Self::BudgetArchived,
            BudgetError::AssetNotAuthorized => Self::AssetNotAuthorized,
            BudgetError::BudgetExpired => Self::BudgetExpired,
            BudgetError::BudgetNotActive => Self::BudgetNotActive,
            BudgetError::InvalidTimeWindow => Self::InvalidTimeWindow,
            BudgetError::InvalidRolloverConfig => Self::InvalidRolloverConfig,
            BudgetError::BudgetOverflow => Self::BudgetOverflow,
            BudgetError::BudgetLimitExceeded => Self::BudgetLimitExceeded,
            BudgetError::BudgetRolloverExceeded => Self::BudgetRolloverExceeded,
            BudgetError::BudgetDailyLimitExceeded => Self::BudgetDailyLimitExceeded,
            BudgetError::BudgetTotalExceeded => Self::BudgetTotalExceeded,
            BudgetError::InvalidRolloverPeriod => Self::InvalidRolloverPeriod,
        }
    }
}
/// Milestone-approval errors, kept separate from the protocol-wide [`Error`]
/// enum so the escrow's milestone state machine can report dedicated,
/// deterministic codes without pushing the canonical table past Soroban's
/// 50-variant ceiling (the same reason [`BudgetError`] exists).
///
/// Codes that already belong to the canonical table are mirrored here with
/// their exact wire value, so a milestone refusal that is really a generic
/// failure — an unknown escrow, a non-arbiter approving, a terminal escrow —
/// still decodes to the number an off-chain consumer already knows. Only
/// [`MilestoneError::InvalidMilestone`] (86) and
/// [`MilestoneError::MilestoneAlreadyCompleted`] (87) extend the escrow band
/// (80-82); `86`/`87` are the next free slots and are never reused.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum MilestoneError {
    /// The referenced escrow does not exist, or the escrow has no milestone
    /// schedule (agent passed a plain escrow to a milestone entrypoint).
    NotFound = 1,
    /// A caller without milestone-review rights attempted an approval, a
    /// dispute or a resolution.
    Unauthorized = 3,
    /// A malformed milestone request (e.g. an unknown index in a call that
    /// does not reach the state machine).
    InvalidInput = 4,
    /// Checked arithmetic on milestone amounts overflowed or divided by zero.
    Overflow = 11,
    /// A milestone payout amount was not strictly positive.
    InvalidAmount = 12,
    /// The escrow is not in a state that permits this milestone transition
    /// (for example it has already been refunded, or the whole schedule was
    /// cancelled).
    InvalidState = 53,
    /// INVALID_MILESTONE: the requested milestone does not exist on the escrow,
    /// the index was not found, or the milestone is currently disputed and
    /// cannot be approved.
    InvalidMilestone = 86,
    /// MILESTONE_ALREADY_COMPLETED: the milestone has already been approved and
    /// paid out; it cannot be approved a second time.
    MilestoneAlreadyCompleted = 87,
}

impl MilestoneError {
    /// Every variant the milestone table can report, in the order the enum
    /// declares them. The audit walks this list, so a variant added to (or
    /// removed from) the enum without a matching entry in
    /// [`MILESTONE_ERROR_CODES`] fails the milestone audit rather than slipping
    /// an undocumented code onto the wire.
    pub const ALL: [MilestoneError; 8] = [
        MilestoneError::NotFound,
        MilestoneError::Unauthorized,
        MilestoneError::InvalidInput,
        MilestoneError::Overflow,
        MilestoneError::InvalidAmount,
        MilestoneError::InvalidState,
        MilestoneError::InvalidMilestone,
        MilestoneError::MilestoneAlreadyCompleted,
    ];

    /// The `u32` code this variant carries on the wire, identical to the value
    /// an off-chain consumer reads from a failed transaction.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// The canonical `UPPER_SNAKE_CASE` name for this variant, held to the same
    /// rules as [`Error::wire_name`]. The six mirrored variants share their
    /// canonical name with [`Error`] because they share its number; only
    /// `INVALID_MILESTONE` and `MILESTONE_ALREADY_COMPLETED` are milestone-only.
    pub const fn wire_name(self) -> &'static str {
        match self {
            MilestoneError::NotFound => "NOT_FOUND",
            MilestoneError::Unauthorized => "UNAUTHORIZED",
            MilestoneError::InvalidInput => "INVALID_INPUT",
            MilestoneError::Overflow => "OVERFLOW",
            MilestoneError::InvalidAmount => "INVALID_AMOUNT",
            MilestoneError::InvalidState => "INVALID_STATE",
            MilestoneError::InvalidMilestone => "INVALID_MILESTONE",
            MilestoneError::MilestoneAlreadyCompleted => "MILESTONE_ALREADY_COMPLETED",
        }
    }
}

/// Every code the milestone-specific [`MilestoneError`] table can report, in
/// declaration order. Kept as a literal so a renumber or a reissued slot is
/// caught by `milestone_error_codes_are_frozen` rather than passing silently.
pub const MILESTONE_ERROR_CODES: [u32; 8] = [1, 3, 4, 11, 12, 53, 86, 87];

impl From<Error> for MilestoneError {
    fn from(error: Error) -> Self {
        match error {
            Error::NotFound => Self::NotFound,
            Error::Unauthorized => Self::Unauthorized,
            Error::InvalidInput => Self::InvalidInput,
            Error::Overflow => Self::Overflow,
            Error::InvalidAmount => Self::InvalidAmount,
            Error::InvalidState => Self::InvalidState,
            _ => Self::InvalidInput,
        }
    }
}

impl From<MilestoneError> for Error {
    fn from(error: MilestoneError) -> Self {
        match error {
            MilestoneError::NotFound => Self::NotFound,
            MilestoneError::Unauthorized => Self::Unauthorized,
            MilestoneError::InvalidInput => Self::InvalidInput,
            MilestoneError::Overflow => Self::Overflow,
            MilestoneError::InvalidAmount => Self::InvalidAmount,
            MilestoneError::InvalidState => Self::InvalidState,
            // The two milestone-specific codes have no canonical equivalent, so
            // they collapse onto the closest generic failure when a caller asks
            // for the protocol-wide error.
            MilestoneError::InvalidMilestone => Self::InvalidInput,
            MilestoneError::MilestoneAlreadyCompleted => Self::InvalidState,
        }
    }
}

/// Alias for the canonical protocol contract error type [`Error`].
pub type ContractError = Error;

/// Alias for [`Error`] under the protocol-wide name used by the checked math
/// helpers in [`math`](crate::math).
pub type AstroidError = Error;

pub const BUDGET_EXCEEDED: Error = Error::BudgetLimitExceeded;
pub const BUDGET_ALLOCATION_EXCEEDED: Error = Error::BudgetLimitExceeded;
pub const BUDGET_ALLOCATION_INVALID_AMOUNT: Error = Error::InvalidAmount;
pub const BUDGET_OVERDRAFT: Error = Error::BudgetLimitExceeded;
pub const INVALID_PERIOD: Error = Error::InvalidTimeWindow;
pub const BUDGET_PERIOD_INVALID: Error = Error::InvalidTimeWindow;
pub const PERIOD_NOT_ELAPSED: Error = Error::TimelockNotExpired;
pub const POLICY_DENIED: Error = Error::PolicyDenied;
pub const UNAUTHORIZED_PRINCIPAL: Error = Error::Unauthorized;
pub const ESCROW_EXPIRED: Error = Error::EscrowExpired;
pub const ESCROW_NOT_EXPIRED: Error = Error::EscrowNotExpired;
pub const ESCROW_NOT_READY: Error = Error::TimeLockActive;
pub const ESCROW_ALREADY_CLAIMED: Error = Error::EscrowAlreadySettled;
pub const INVALID_RELEASE_CONDITION: Error = Error::InvalidThreshold;
pub const MULTISIG_THRESHOLD_NOT_MET: Error = Error::ThresholdNotMet;
pub const MULTISIG_DUPLICATE_SIGNER: Error = Error::AlreadySigned;
pub const REGISTRY_ALREADY_INITIALIZED: Error = Error::AlreadyInitialized;
