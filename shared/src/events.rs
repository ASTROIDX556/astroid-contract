//! Standardized cross-cutting events.
//!
//! Per PRD Doc 7 the backend subscribes to a fixed set of protocol events to
//! drive analytics, notifications and audit logs. These helpers publish those
//! events with a consistent topic/data schema so that every contract emits them
//! identically. Contracts may also publish additional, contract-specific events
//! directly; these are the shared "standard" set.
//!
//! Two layers are provided:
//!
//! 1. **Typed [`ContractEvent`]** — a single `ContractEvent` enum that is the
//!    canonical, structured schema consumed by off-chain indexers. Each variant
//!    publishes under one topic equal to the variant symbol (e.g. `WalletCreated`)
//!    with a strongly-typed payload, so consumers get stable, self-describing
//!    events across every contract.
//! 2. **Tuple-topic helpers** — convenience functions publishing the legacy
//!    `(Symbol category, Symbol action)` tuple topics, retained for backwards
//!    compatibility with existing dashboards.
//!
//! The two layers are emitted together on key state transitions so neither
//! existing nor new consumers break.
//!
//! ## Topic naming convention (Issue #493)
//!
//! Every tuple-topic event published by an Astroid contract follows one shape:
//!
//! ```text
//! (category, action)            -- e.g. ("budget", "consumed")
//! (category, action, subject)   -- e.g. ("org", "register", org_id)
//! ```
//!
//! * `category` is one of the constants in [`topic`] — the noun naming the
//!   contract domain or resource the event concerns (`budget`, `policy`,
//!   `proposal`, ...). Contracts never spell a category inline, so a typo can
//!   no longer split one stream into two.
//! * `action` is a lower-case `symbol_short!` verb or past participle of at
//!   most nine characters (`created`, `approved`, `win_roll`, ...).
//! * `subject`, when present, is the identifier an indexer filters on without
//!   decoding the payload (an org id, an escrow id).
//!
//! Payloads carry identifiers and amounts only — never secrets, signatures or
//! off-chain configuration. Contracts publish through [`emit`] /
//! [`emit_for`] (or a named helper below built on them) rather than calling
//! `env.events().publish` directly, so every event in the protocol goes
//! through one audited builder.

use crate::types::{AssetAmount, ModuleKind};
use soroban_sdk::{
    contracttype, symbol_short, Address, BytesN, Env, IntoVal, String, Symbol, Val, Vec,
};

pub fn escrow_funded(env: &Env, escrow_id: u64, sender: &Address, amount: i128) {
    emit_for(
        env,
        topic::ESCROW,
        symbol_short!("funded"),
        escrow_id,
        (sender.clone(), amount),
    );
}

/// Standardized wallet transfer event payload (Issue #462 / #538).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalletTransferEvent {
    pub wallet_id: u64,
    pub from: Address,
    pub to: Address,
    pub asset: Address,
    pub amount: i128,
    pub timestamp: u64,
}

/// Standardized treasury allocation event payload (Issue #462 / #538).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreasuryAllocationEvent {
    pub org: String,
    pub recipient: Address,
    pub asset: Address,
    pub amount: i128,
    pub timestamp: u64,
}

/// Publishes a wallet value movement as the canonical
/// [`ContractEvent::TransferExecuted`], so an indexer dispatches on
/// `topic[0]` alone and the wallet publishes no ad-hoc `("wallet", ...)`
/// topics. `_wallet_id` is kept so call sites stay explicit about which wallet
/// the movement belongs to.
pub fn emit_wallet_transfer(
    env: &Env,
    _wallet_id: u64,
    from: &Address,
    to: &Address,
    asset: &Address,
    amount: i128,
) {
    publish(
        env,
        ContractEvent::TransferExecuted {
            from: from.clone(),
            to: to.clone(),
            asset: asset.clone(),
            amount,
        },
    );
}

pub fn emit_treasury_allocation(
    env: &Env,
    org: &String,
    recipient: &Address,
    asset: &Address,
    amount: i128,
) {
    let timestamp = env.ledger().timestamp();
    env.events().publish(
        (topic::TREASURY, symbol_short!("allocate"), org.clone()),
        TreasuryAllocationEvent {
            org: org.clone(),
            recipient: recipient.clone(),
            asset: asset.clone(),
            amount,
            timestamp,
        },
    );
}
/// Canonical topic categories (Issue #493).
///
/// The first topic of every tuple-topic event is one of these symbols. They
/// are `symbol_short!` constants, so using them costs nothing at runtime and
/// keeps the on-wire encoding identical to the previous inline spellings.
pub mod topic {
    use soroban_sdk::{symbol_short, Symbol};

    /// Registry contract lifecycle (`init`, `setadmin`, `frozen`, ...).
    pub const REGISTRY: Symbol = symbol_short!("registry");
    /// Organization records held by the registry.
    pub const ORG: Symbol = symbol_short!("org");
    /// Module bindings held by the registry.
    pub const MODULE: Symbol = symbol_short!("module");
    /// Role grants held by the registry.
    pub const ROLE: Symbol = symbol_short!("role");
    /// Module version table / upgrade lifecycle.
    pub const VERSION: Symbol = symbol_short!("version");
    /// Registry administrators.
    pub const ADMIN: Symbol = symbol_short!("admin");
    /// Approved Wasm hashes.
    pub const WASM: Symbol = symbol_short!("wasm");
    /// Agent wallets.
    pub const WALLET: Symbol = symbol_short!("wallet");
    /// Multisig signer set.
    pub const SIGNER: Symbol = symbol_short!("signer");
    /// Multisig threshold.
    pub const THRESHOLD: Symbol = symbol_short!("threshold");
    /// Time-locked multisig governance changes.
    pub const GOVCHANGE: Symbol = symbol_short!("govchange");
    /// Emergency lock.
    pub const EMERGENCY: Symbol = symbol_short!("emergency");
    /// Batched multisig calls.
    pub const BATCH: Symbol = symbol_short!("batch");
    /// Time-locked operations (multisig delay, treasury queue).
    pub const TIMELOCK: Symbol = symbol_short!("timelock");
    /// Proposal lifecycle.
    pub const PROPOSAL: Symbol = symbol_short!("proposal");
    /// Treasury custody and configuration.
    pub const TREASURY: Symbol = symbol_short!("treasury");
    /// Treasury milestone disbursements.
    pub const MILESTONE: Symbol = symbol_short!("milestone");
    /// Budget allocations and spending windows.
    pub const BUDGET: Symbol = symbol_short!("budget");
    /// Policy configuration and evaluation.
    pub const POLICY: Symbol = symbol_short!("policy");
    /// Escrow lifecycle.
    pub const ESCROW: Symbol = symbol_short!("escrow");
    /// Value transfers.
    pub const TRANSFER: Symbol = symbol_short!("transfer");
}

/// Publish a standardized `(category, action)` event (Issue #493).
///
/// `category` should be one of the [`topic`] constants. This is the single
/// builder behind every two-topic event in the protocol.
pub fn emit<D>(env: &Env, category: Symbol, action: Symbol, data: D)
where
    D: IntoVal<Env, Val>,
{
    env.events().publish((category, action), data);
}

/// Publish a standardized `(category, action, subject)` event (Issue #493).
///
/// The third topic is the identifier subscribers filter on without decoding
/// the payload (an org id, an escrow id, a proposal id).
pub fn emit_for<S, D>(env: &Env, category: Symbol, action: Symbol, subject: S, data: D)
where
    S: IntoVal<Env, Val>,
    D: IntoVal<Env, Val>,
{
    env.events().publish((category, action, subject), data);
}

/// Publish a standardized `(category, action, subject, qualifier)` event
/// (Issue #493) — used where an identifier alone is ambiguous, e.g. a module
/// binding keyed by `(org, kind)` or a version keyed by `(kind, version)`.
pub fn emit_for_pair<S, Q, D>(
    env: &Env,
    category: Symbol,
    action: Symbol,
    subject: S,
    qualifier: Q,
    data: D,
) where
    S: IntoVal<Env, Val>,
    Q: IntoVal<Env, Val>,
    D: IntoVal<Env, Val>,
{
    env.events()
        .publish((category, action, subject, qualifier), data);
}

/// Typed payload of the upgrade audit trail: who did what to which version of
/// a module kind, and when. Emitted as part of every upgrade-lifecycle event
/// (`UpgradeProposed`, `UpgradeCommitted`, `UpgradeRejected`) and stored
/// on-chain as an immutable historical log by the registry, so off-chain
/// indexers and on-chain readers see one identical audit schema.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeAudit {
    /// The module kind whose upgrade path this record concerns.
    pub kind: ModuleKind,
    /// The version number involved in the action.
    pub version: u32,
    /// The Wasm hash involved in the action.
    pub wasm_hash: BytesN<32>,
    /// The organization the action was taken under.
    pub org: String,
    /// The account that performed the action (proposer, committing admin,
    /// or rejecting actor).
    pub actor: Address,
    /// Unix timestamp of the action.
    pub recorded_at: u64,
}

/// Typed payload of [`ContractEvent::EscrowExpired`].
///
/// Published when an escrow reaches its expiration deadline or when a keeper
/// reclaims an expired escrow's remaining custody. `amount` is the value still
/// held for the sender at that instant; `expired_at` is the ledger timestamp
/// that made the escrow expire.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowExpiration {
    pub escrow_id: u64,
    pub sender: Address,
    pub amount: i128,
    pub expired_at: u64,
}

/// Typed payload of [`ContractEvent::DepositRecorded`].
///
/// A compact, self-describing record of value entering protocol custody: who
/// sent it, which asset and amount actually arrived, the custodian's recorded
/// balance afterwards, and the ledger timestamp that made the deposit final.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepositRecorded {
    pub org: String,
    pub from: Address,
    pub asset: Address,
    pub amount: i128,
    pub balance: i128,
    pub recorded_at: u64,
}

/// Canonical, structured event schema emitted by every Astroid contract.
///
/// Publish with `events::publish(env, ContractEvent::Variant { .. })`. Each
/// variant becomes a single-topic event (the variant symbol) carrying a typed
/// payload, giving off-chain indexers one stable schema to track state changes
/// such as module updates, wallet/registry state changes, treasury
/// configuration, budget allocations and policy violations.
#[derive(Clone)]
pub enum ContractEvent {
    /// A module was registered or updated in the registry.
    RegistryModuleUpdated {
        org: String,
        kind: ModuleKind,
        address: Address,
    },
    /// An organization's owner changed.
    OrgOwnerChanged { org: String, new_owner: Address },
    /// The registry was frozen (`frozen = true`) or unfrozen (`frozen = false`).
    RegistryFrozen { org: String, frozen: bool },
    /// A contract implementation upgrade was proposed for a module kind.
    /// Carries the audit payload ([`UpgradeAudit`]) written to the registry's
    /// historical upgrade log at the same moment.
    UpgradeProposed { audit: UpgradeAudit },
    /// A proposed upgrade was rejected or withdrawn.
    UpgradeRejected { audit: UpgradeAudit },
    /// A proposed upgrade was committed: the implementation address was
    /// recorded in the version table and its Wasm hash approved for the kind.
    UpgradeCommitted {
        audit: UpgradeAudit,
        address: Address,
    },
    // NOTE: there is deliberately no "upgrade attempt rejected" event. A
    // Soroban invocation is atomic: every event and storage write of a call
    // that returns an error is rolled back, so an event published on a failure
    // path could never be observed on-chain. Refused upgrade attempts (an
    // unauthorized actor, a re-proposal of already-approved bytecode, …) stay
    // visible off-chain as reverted transactions carrying their error code;
    // the UpgradeProposed/UpgradeCommitted/UpgradeRejected events and the
    // registry's on-chain audit log cover the actions that took effect.
    /// A contract implementation version was registered in the global upgrade
    /// map, bound to the approved WASM hash it runs.
    RegistryVersionRegistered {
        kind: ModuleKind,
        version: u32,
        address: Address,
        wasm_hash: BytesN<32>,
    },
    /// An organization's module was moved onto a newer registered implementation
    /// through the validated upgrade path (Issue #249).
    ///
    /// `from_version` is `0` when the module was registered by address and had
    /// not been upgraded before, so a consumer reading the log can tell a first
    /// validated step apart from a later one. `wasm_hash` is the approved hash
    /// `address` is bound to in the version map — never a caller-supplied one.
    RegistryModuleUpgraded {
        org: String,
        kind: ModuleKind,
        from_version: u32,
        to_version: u32,
        address: Address,
        wasm_hash: BytesN<32>,
    },
    /// The registry replaced its own code with a newer published implementation
    /// (Issue #206).
    ///
    /// `from_version` is `0` for a registry that was deployed before the upgrade
    /// map was tracking its own version, so a consumer can tell the first
    /// validated self-upgrade apart from a later one. `to_version` is the
    /// published `Organization` version the target hash is bound to — the
    /// registry resolved it from its upgrade map, it was never caller-supplied,
    /// and it is strictly greater than `from_version`, so this event is the
    /// audit trail that the registry's own version never went backwards.
    RegistryUpgraded {
        from_version: u32,
        to_version: u32,
        wasm_hash: BytesN<32>,
    },
    /// An organization owner (or the protocol admin) pre-flighted a module
    /// version transition through the registry's validated upgrade path
    /// (Issue #445).
    ///
    /// `from_version` is the pin read from the registry, never a caller-supplied
    /// value, and `to_version` is strictly greater — the event is the audit
    /// trail that a proposed step was checked for monotonicity and found sound.
    /// A refused step emits nothing: the invocation reverts atomically.
    RegistryUpgradeValidated {
        org: String,
        kind: ModuleKind,
        from_version: u32,
        to_version: u32,
        actor: Address,
    },
    /// A wallet was created.
    WalletCreated { wallet_id: u64, owner: Address },
    /// A wallet changed lifecycle state (`state` is e.g. `frozen`/`paused`/...).
    WalletStateChanged { wallet_id: u64, state: Symbol },
    /// The wallet contract's circuit breaker was tripped by `by`.
    WalletPaused { by: Address },
    /// The wallet contract's circuit breaker was reset by `by`.
    WalletUnpaused { by: Address },
    /// Value was deposited into a wallet's internal balance.
    ///
    /// Distinct from [`ContractEvent::TransferExecuted`]: that reports the token
    /// leg (custody in, recipient out), this attributes it to the wallet it
    /// credited.
    WalletFunded {
        wallet_id: u64,
        from: Address,
        asset: Address,
        amount: i128,
    },
    /// Value left a wallet for its owner.
    WalletWithdrawn {
        wallet_id: u64,
        to: Address,
        asset: Address,
        amount: i128,
    },
    /// A spend cleared the wallet's policy gate. Emitted only on the passing
    /// path: a denial reverts the invocation, so the policy contract's own
    /// [`ContractEvent::PolicyViolation`] is what reports a refusal, and this
    /// event is the record that the gate was consulted and allowed the spend.
    WalletPolicyChecked {
        wallet_id: u64,
        asset: Address,
        amount: i128,
    },
    /// The wallet's policy gate was wired to a policy contract.
    WalletPolicyConfigured { policy: Address },
    /// The wallet's policy gate was removed; subsequent spends run ungated.
    WalletPolicyCleared,
    /// A wallet was granted or revoked an exemption from the policy gate.
    WalletPolicyBypassChanged { wallet_id: u64, bypass: bool },
    /// A per-asset velocity ceiling was set on a wallet.
    WalletVelocityLimitSet {
        wallet_id: u64,
        asset: Address,
        max_amount: i128,
        window_seconds: u64,
    },
    /// A per-asset velocity ceiling was removed from a wallet.
    WalletVelocityLimitCleared { wallet_id: u64, asset: Address },
    /// A transfer was blocked by a wallet's rolling spending velocity guardrail
    /// (Issue #588).
    WalletVelocityLimitExceeded {
        wallet_id: u64,
        asset: Address,
        attempted_amount: i128,
        current_spent: i128,
        max_amount: i128,
        window_seconds: u64,
    },
    /// A per-wallet rate limit was set. A `window_seconds` of `0` reports that
    /// the limit was disabled and its usage cleared; a `0` cap means that
    /// dimension is unlimited.
    WalletRateLimitSet {
        wallet_id: u64,
        max_volume: i128,
        max_count: u32,
        window_seconds: u64,
    },
    /// A wallet's rate limit was removed.
    WalletRateLimitCleared { wallet_id: u64 },
    /// The wallet's emergency guardian was (re)designated.
    WalletGuardianChanged { guardian: Address },
    /// A supporting module was wired into the wallet (`module` is e.g.
    /// `budget`/`registry`), replacing any previous address.
    WalletModuleWired { module: Symbol, address: Address },
    /// A per-asset budget envelope was bound to the wallet.
    WalletAssetBudgetSet { asset: Address, budget_id: String },
    /// A role on a wallet changed. `role` is the role granted, and is `None` on
    /// a revocation, where the account simply holds nothing.
    WalletRoleChanged {
        wallet_id: u64,
        account: Address,
        role: Option<Symbol>,
        action: Symbol,
    },
    /// A batch passed policy, velocity and budget validation and was executed
    /// atomically. One event for the whole batch, so the log stays concise;
    /// the individual token transfers remain visible as SAC events.
    WalletBatchValidated {
        wallet_id: u64,
        executed: u32,
        total_amount: i128,
        budget_remaining: i128,
    },
    /// Value moved out of a contract to a recipient.
    TransferExecuted {
        from: Address,
        to: Address,
        asset: Address,
        amount: i128,
    },
    /// Value moved out of a contract to several recipients in one atomic batch.
    /// Emitted once per batch (not once per leg) to keep the log concise; the
    /// individual token transfers remain visible as SAC events.
    BatchTransferExecuted {
        from: Address,
        asset: Address,
        count: u32,
        total: i128,
    },
    /// A treasury configuration field was updated (`action` is e.g. `policy`).
    TreasuryConfigUpdated { org: String, action: Symbol },
    /// A treasury was frozen by the multisig.
    TreasuryFrozen { org: String },
    /// A treasury was unfrozen by the multisig.
    TreasuryUnfrozen { org: String },
    /// Value was deposited into a treasury. `amount` is what actually
    /// arrived in custody (a fee-on-transfer token delivers less than was
    /// requested), and `balance` is the treasury's recorded balance of
    /// `asset` after the deposit.
    TreasuryDeposited {
        org: String,
        from: Address,
        asset: Address,
        amount: i128,
        balance: i128,
    },
    /// A deposit was recorded by any protocol custodian (treasury, wallet or
    /// escrow). Carries [`DepositRecorded`], one stable schema across all of
    /// them (Issue #520).
    DepositRecorded { record: DepositRecorded },
    /// Value was withdrawn from a treasury. `balance` is the treasury's
    /// recorded balance of `asset` after the withdrawal.
    TreasuryWithdrawn {
        org: String,
        to: Address,
        asset: Address,
        amount: i128,
        balance: i128,
    },
    /// Audit trail for a treasury outflow: who invoked the withdrawal, who
    /// received it, and whether the registry verified that caller as the
    /// organization's recorded governance module.
    TreasuryWithdrawalAudit {
        org: String,
        caller: Address,
        to: Address,
        asset: Address,
        amount: i128,
        registry_verified: bool,
        recorded_at: u64,
    },
    /// A budget was allocated, consumed or rolled over (`action` describes which).
    BudgetUpdated {
        budget_id: String,
        action: Symbol,
        amount: i128,
    },
    /// A budget's spending limit was adjusted (`set_limit` or `fund` operations).
    /// Carries the old and new limits so external monitoring can track the change.
    BudgetLimitAdjusted {
        budget_id: String,
        old_limit: i128,
        new_limit: i128,
        authorizer: Address,
    },
    /// A budget period rolled over: unspent allowance carried into the next period
    /// (or reset when rollover is disabled). This is the canonical rollover event
    /// off-chain consumers should index for period-boundary tracking.
    BudgetRollover {
        budget_id: String,
        periods_elapsed: u64,
        carry_over: i128,
        new_window_start: u64,
    },
    /// A policy was created with initial configuration.
    PolicyCreated { policy_id: String, owner: Address },
    /// A policy's rule or configuration was modified.
    PolicyModified {
        policy_id: String,
        action: Symbol,
        modified_by: Address,
    },
    /// A policy's rule or configuration item was removed.
    PolicyRevoked {
        policy_id: String,
        item_type: Symbol,
        item_id: String,
        revoked_by: Address,
    },
    /// A policy's spending threshold or allowance was updated.
    PolicyThresholdUpdated {
        policy_id: String,
        asset: Address,
        old_limit: i128,
        new_limit: i128,
        updated_by: Address,
    },
    /// A policy rejected a transfer.
    PolicyViolation { policy_id: String, reason: Symbol },
    /// Spending velocity rate limit exceeded.
    PolicyVelocityExceeded {
        policy_id: String,
        agent: Address,
        amount: i128,
        limit: i128,
        window_seconds: u64,
    },
    /// A policy allowed a transfer (Issue #774): the counterpart of
    /// `PolicyViolation` so an indexer can account for every evaluated
    /// transaction, approved or denied, without inferring an approval from
    /// the absence of a violation event.
    PolicyApproved {
        policy_id: String,
        asset: Address,
        recipient: Address,
        amount: i128,
    },
    /// A policy rejected a transfer because its configured duration expired
    /// (`checked_at >= expired_at`, Issue #587).
    PolicyExpired {
        policy_id: String,
        expired_at: u64,
        checked_at: u64,
    },
    /// An escrow was created and funded: custody of the listed assets moved
    /// from the sender to the contract (Issue #292).
    EscrowCreated {
        escrow_id: u64,
        sender: Address,
        recipient: Address,
        assets: Vec<AssetAmount>,
        deadline: u64,
    },
    /// An escrow's held assets were released to its recipient, whether via the
    /// standard arbiter path or a signature-based manual override.
    EscrowReleased {
        escrow_id: u64,
        recipient: Address,
        assets: Vec<AssetAmount>,
    },
    /// An escrow's remaining custody balance was returned to its sender,
    /// whether via the timed-out refund paths or a pre-deadline cancellation
    /// (Issue #292).
    EscrowRefunded {
        escrow_id: u64,
        sender: Address,
        assets: Vec<AssetAmount>,
    },
    /// An escrow reached its expiration deadline, or an expired escrow's
    /// remaining custody was reclaimed and its storage entries removed
    /// (Issue #521). Carries [`EscrowExpiration`].
    EscrowExpired { expiration: EscrowExpiration },
    /// Gas usage telemetry for a single operation execution.
    GasTelemetry {
        operation: Symbol,
        gas_used: u64,
        storage_bytes: u64,
    },
    /// Cumulative resource usage summary for an entire transaction.
    TransactionSummary {
        total_gas: u64,
        total_cpu: u64,
        total_storage: u64,
        operation_count: u32,
    },
}

/// Publish a [`ContractEvent`] using the canonical schema.
///
/// Each variant is emitted under a single topic equal to the variant symbol
/// (e.g. `WalletCreated`) carrying the variant's fields as a typed payload, so
/// off-chain indexers get one stable, self-describing schema per event.
pub fn publish(env: &Env, event: ContractEvent) {
    match event {
        ContractEvent::RegistryModuleUpdated { org, kind, address } => {
            env.events().publish(
                (Symbol::new(env, "RegistryModuleUpdated"),),
                (org, kind, address),
            );
        }
        ContractEvent::OrgOwnerChanged { org, new_owner } => {
            env.events()
                .publish((Symbol::new(env, "OrgOwnerChanged"),), (org, new_owner));
        }
        ContractEvent::RegistryFrozen { org, frozen } => {
            env.events()
                .publish((Symbol::new(env, "RegistryFrozen"),), (org, frozen));
        }
        ContractEvent::UpgradeProposed { audit } => {
            env.events()
                .publish((Symbol::new(env, "UpgradeProposed"),), audit);
        }
        ContractEvent::UpgradeRejected { audit } => {
            env.events()
                .publish((Symbol::new(env, "UpgradeRejected"),), audit);
        }
        ContractEvent::UpgradeCommitted { audit, address } => {
            env.events()
                .publish((Symbol::new(env, "UpgradeCommitted"),), (audit, address));
        }
        ContractEvent::RegistryVersionRegistered {
            kind,
            version,
            address,
            wasm_hash,
        } => {
            env.events().publish(
                (Symbol::new(env, "RegistryVersionRegistered"),),
                (kind, version, address, wasm_hash),
            );
        }
        ContractEvent::RegistryModuleUpgraded {
            org,
            kind,
            from_version,
            to_version,
            address,
            wasm_hash,
        } => {
            env.events().publish(
                (Symbol::new(env, "RegistryModuleUpgraded"),),
                (org, kind, from_version, to_version, address, wasm_hash),
            );
        }
        ContractEvent::RegistryUpgraded {
            from_version,
            to_version,
            wasm_hash,
        } => {
            env.events().publish(
                (Symbol::new(env, "RegistryUpgraded"),),
                (from_version, to_version, wasm_hash),
            );
        }
        ContractEvent::RegistryUpgradeValidated {
            org,
            kind,
            from_version,
            to_version,
            actor,
        } => {
            env.events().publish(
                (Symbol::new(env, "RegistryUpgradeValidated"),),
                (org, kind, from_version, to_version, actor),
            );
        }
        ContractEvent::WalletCreated { wallet_id, owner } => {
            env.events()
                .publish((Symbol::new(env, "WalletCreated"),), (wallet_id, owner));
        }
        ContractEvent::WalletPaused { by } => {
            env.events()
                .publish((Symbol::new(env, "WalletPaused"),), by);
        }
        ContractEvent::WalletUnpaused { by } => {
            env.events()
                .publish((Symbol::new(env, "WalletUnpaused"),), by);
        }
        ContractEvent::WalletStateChanged { wallet_id, state } => {
            env.events().publish(
                (Symbol::new(env, "WalletStateChanged"),),
                (wallet_id, state),
            );
        }
        ContractEvent::WalletFunded {
            wallet_id,
            from,
            asset,
            amount,
        } => {
            env.events().publish(
                (Symbol::new(env, "WalletFunded"),),
                (wallet_id, from, asset, amount),
            );
        }
        ContractEvent::WalletWithdrawn {
            wallet_id,
            to,
            asset,
            amount,
        } => {
            env.events().publish(
                (Symbol::new(env, "WalletWithdrawn"),),
                (wallet_id, to, asset, amount),
            );
        }
        ContractEvent::WalletPolicyChecked {
            wallet_id,
            asset,
            amount,
        } => {
            env.events().publish(
                (Symbol::new(env, "WalletPolicyChecked"),),
                (wallet_id, asset, amount),
            );
        }
        ContractEvent::WalletPolicyConfigured { policy } => {
            env.events()
                .publish((Symbol::new(env, "WalletPolicyConfigured"),), (policy,));
        }
        ContractEvent::WalletPolicyCleared => {
            env.events()
                .publish((Symbol::new(env, "WalletPolicyCleared"),), ());
        }
        ContractEvent::WalletPolicyBypassChanged { wallet_id, bypass } => {
            env.events().publish(
                (Symbol::new(env, "WalletPolicyBypassChanged"),),
                (wallet_id, bypass),
            );
        }
        ContractEvent::WalletVelocityLimitSet {
            wallet_id,
            asset,
            max_amount,
            window_seconds,
        } => {
            env.events().publish(
                (Symbol::new(env, "WalletVelocityLimitSet"),),
                (wallet_id, asset, max_amount, window_seconds),
            );
        }
        ContractEvent::WalletVelocityLimitCleared { wallet_id, asset } => {
            env.events().publish(
                (Symbol::new(env, "WalletVelocityLimitCleared"),),
                (wallet_id, asset),
            );
        }
        ContractEvent::WalletVelocityLimitExceeded {
            wallet_id,
            asset,
            attempted_amount,
            current_spent,
            max_amount,
            window_seconds,
        } => {
            env.events().publish(
                (Symbol::new(env, "WalletVelocityLimitExceeded"),),
                (
                    wallet_id,
                    asset,
                    attempted_amount,
                    current_spent,
                    max_amount,
                    window_seconds,
                ),
            );
        }
        ContractEvent::WalletRateLimitSet {
            wallet_id,
            max_volume,
            max_count,
            window_seconds,
        } => {
            env.events().publish(
                (Symbol::new(env, "WalletRateLimitSet"),),
                (wallet_id, max_volume, max_count, window_seconds),
            );
        }
        ContractEvent::WalletRateLimitCleared { wallet_id } => {
            env.events()
                .publish((Symbol::new(env, "WalletRateLimitCleared"),), (wallet_id,));
        }
        ContractEvent::WalletGuardianChanged { guardian } => {
            env.events()
                .publish((Symbol::new(env, "WalletGuardianChanged"),), (guardian,));
        }
        ContractEvent::WalletModuleWired { module, address } => {
            env.events()
                .publish((Symbol::new(env, "WalletModuleWired"),), (module, address));
        }
        ContractEvent::WalletAssetBudgetSet { asset, budget_id } => {
            env.events().publish(
                (Symbol::new(env, "WalletAssetBudgetSet"),),
                (asset, budget_id),
            );
        }
        ContractEvent::WalletRoleChanged {
            wallet_id,
            account,
            role,
            action,
        } => {
            env.events().publish(
                (Symbol::new(env, "WalletRoleChanged"),),
                (wallet_id, account, role, action),
            );
        }
        ContractEvent::WalletBatchValidated {
            wallet_id,
            executed,
            total_amount,
            budget_remaining,
        } => {
            env.events().publish(
                (Symbol::new(env, "WalletBatchValidated"),),
                (wallet_id, executed, total_amount, budget_remaining),
            );
        }
        ContractEvent::TransferExecuted {
            from,
            to,
            asset,
            amount,
        } => {
            env.events().publish(
                (Symbol::new(env, "TransferExecuted"),),
                (from, to, asset, amount),
            );
        }
        ContractEvent::BatchTransferExecuted {
            from,
            asset,
            count,
            total,
        } => {
            env.events().publish(
                (Symbol::new(env, "BatchTransferExecuted"),),
                (from, asset, count, total),
            );
        }
        ContractEvent::TreasuryConfigUpdated { org, action } => {
            env.events()
                .publish((Symbol::new(env, "TreasuryConfigUpdated"),), (org, action));
        }
        ContractEvent::BudgetUpdated {
            budget_id,
            action,
            amount,
        } => {
            env.events().publish(
                (Symbol::new(env, "BudgetUpdated"),),
                (budget_id, action, amount),
            );
        }
        ContractEvent::BudgetLimitAdjusted {
            budget_id,
            old_limit,
            new_limit,
            authorizer,
        } => {
            env.events().publish(
                (Symbol::new(env, "BudgetLimitAdjusted"),),
                (budget_id, old_limit, new_limit, authorizer),
            );
        }
        ContractEvent::BudgetRollover {
            budget_id,
            periods_elapsed,
            carry_over,
            new_window_start,
        } => {
            env.events().publish(
                (Symbol::new(env, "BudgetRollover"),),
                (budget_id, periods_elapsed, carry_over, new_window_start),
            );
        }
        ContractEvent::PolicyCreated { policy_id, owner } => {
            env.events()
                .publish((Symbol::new(env, "PolicyCreated"),), (policy_id, owner));
        }
        ContractEvent::PolicyModified {
            policy_id,
            action,
            modified_by,
        } => {
            env.events().publish(
                (Symbol::new(env, "PolicyModified"),),
                (policy_id, action, modified_by),
            );
        }
        ContractEvent::PolicyRevoked {
            policy_id,
            item_type,
            item_id,
            revoked_by,
        } => {
            env.events().publish(
                (Symbol::new(env, "PolicyRevoked"),),
                (policy_id, item_type, item_id, revoked_by),
            );
        }
        ContractEvent::PolicyThresholdUpdated {
            policy_id,
            asset,
            old_limit,
            new_limit,
            updated_by,
        } => {
            env.events().publish(
                (Symbol::new(env, "PolicyThresholdUpdated"),),
                (policy_id, asset, old_limit, new_limit, updated_by),
            );
        }
        ContractEvent::PolicyViolation { policy_id, reason } => {
            env.events()
                .publish((Symbol::new(env, "PolicyViolation"),), (policy_id, reason));
        }
        ContractEvent::PolicyVelocityExceeded {
            policy_id,
            agent,
            amount,
            limit,
            window_seconds,
        } => {
            env.events().publish(
                (Symbol::new(env, "PolicyVelocityExceeded"),),
                (policy_id, agent, amount, limit, window_seconds),
            );
        }
        ContractEvent::PolicyApproved {
            policy_id,
            asset,
            recipient,
            amount,
        } => {
            env.events().publish(
                (Symbol::new(env, "PolicyApproved"),),
                (policy_id, asset, recipient, amount),
            );
        }
        ContractEvent::PolicyExpired {
            policy_id,
            expired_at,
            checked_at,
        } => {
            env.events().publish(
                (Symbol::new(env, "PolicyExpired"),),
                (policy_id, expired_at, checked_at),
            );
        }
        ContractEvent::TreasuryFrozen { org } => {
            env.events()
                .publish((Symbol::new(env, "TreasuryFrozen"),), org);
        }
        ContractEvent::TreasuryUnfrozen { org } => {
            env.events()
                .publish((Symbol::new(env, "TreasuryUnfrozen"),), org);
        }
        ContractEvent::TreasuryDeposited {
            org,
            from,
            asset,
            amount,
            balance,
        } => {
            env.events().publish(
                (Symbol::new(env, "TreasuryDeposited"),),
                (org, from, asset, amount, balance),
            );
        }
        ContractEvent::DepositRecorded { record } => {
            env.events()
                .publish((Symbol::new(env, "DepositRecorded"),), record);
        }
        ContractEvent::TreasuryWithdrawn {
            org,
            to,
            asset,
            amount,
            balance,
        } => {
            env.events().publish(
                (Symbol::new(env, "TreasuryWithdrawn"),),
                (org, to, asset, amount, balance),
            );
        }
        ContractEvent::TreasuryWithdrawalAudit {
            org,
            caller,
            to,
            asset,
            amount,
            registry_verified,
            recorded_at,
        } => {
            env.events().publish(
                (Symbol::new(env, "TreasuryWithdrawalAudit"),),
                (
                    org,
                    caller,
                    to,
                    asset,
                    amount,
                    registry_verified,
                    recorded_at,
                ),
            );
        }
        ContractEvent::EscrowCreated {
            escrow_id,
            sender,
            recipient,
            assets,
            deadline,
        } => {
            env.events().publish(
                (Symbol::new(env, "EscrowCreated"),),
                (escrow_id, sender, recipient, assets, deadline),
            );
        }
        ContractEvent::EscrowReleased {
            escrow_id,
            recipient,
            assets,
        } => {
            env.events().publish(
                (Symbol::new(env, "EscrowReleased"),),
                (escrow_id, recipient, assets),
            );
        }
        ContractEvent::EscrowRefunded {
            escrow_id,
            sender,
            assets,
        } => {
            env.events().publish(
                (Symbol::new(env, "EscrowRefunded"),),
                (escrow_id, sender, assets),
            );
        }
        ContractEvent::EscrowExpired { expiration } => {
            env.events()
                .publish((Symbol::new(env, "EscrowExpired"),), expiration);
        }
        ContractEvent::GasTelemetry {
            operation,
            gas_used,
            storage_bytes,
        } => {
            env.events().publish(
                (Symbol::new(env, "GasTelemetry"),),
                (operation, gas_used, storage_bytes),
            );
        }
        ContractEvent::TransactionSummary {
            total_gas,
            total_cpu,
            total_storage,
            operation_count,
        } => {
            env.events().publish(
                (Symbol::new(env, "TransactionSummary"),),
                (total_gas, total_cpu, total_storage, operation_count),
            );
        }
    }
}

/// `TransferExecuted` — topic `("transfer", "executed")`.
pub fn transfer_executed(env: &Env, from: &Address, to: &Address, asset: &Address, amount: i128) {
    emit(
        env,
        topic::TRANSFER,
        symbol_short!("executed"),
        (from.clone(), to.clone(), asset.clone(), amount),
    );
}

/// Typed payload of the standardized escrow settlement events (Issue #536).
///
/// Shared by [`escrow_funds_released`] and [`escrow_funds_refunded`] so an
/// indexer decodes one schema for both outcomes of an escrow:
///
/// * `escrow_id` — the escrow that settled (also carried as the third topic,
///   so a subscriber can filter one escrow without decoding payloads);
/// * `recipient` — the account the funds moved to: the escrow's recipient on
///   a release, its sender on a refund;
/// * `amount` — the custody value this call moved, summed across every
///   asset the escrow holds (the same unit as `Escrow::funded_amount`);
/// * `timestamp` — the ledger timestamp of the settlement, following the
///   payload-ends-with-timestamp convention from Issue #222.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowSettlement {
    pub escrow_id: u64,
    pub recipient: Address,
    pub amount: i128,
    pub timestamp: u64,
}

/// Topic action symbol of [`escrow_funds_released`].
pub const ESCROW_FUNDS_RELEASED: Symbol = symbol_short!("fund_rel");
/// Topic action symbol of [`escrow_funds_refunded`].
pub const ESCROW_FUNDS_REFUNDED: Symbol = symbol_short!("fund_ref");

/// `EscrowFundsReleased` — topic `("escrow", "fund_rel", escrow_id)`, data
/// [`EscrowSettlement`].
///
/// Published on every path that pays an escrow's held funds out to its
/// recipient (arbiter release and signature-override release).
pub fn escrow_created(
    env: &Env,
    escrow_id: u64,
    sender: &Address,
    recipient: &Address,
    arbiter: &Address,
) {
    emit_for(
        env,
        topic::ESCROW,
        symbol_short!("created"),
        escrow_id,
        (sender.clone(), recipient.clone(), arbiter.clone()),
    );
}

pub fn escrow_created_v2(
    env: &Env,
    escrow_id: u64,
    sender: &Address,
    recipient: &Address,
    assets: &Vec<AssetAmount>,
    deadline: u64,
) {
    emit_for(
        env,
        topic::ESCROW,
        symbol_short!("created"),
        escrow_id,
        (sender.clone(), recipient.clone(), assets.clone(), deadline),
    );
    publish(
        env,
        ContractEvent::EscrowCreated {
            escrow_id,
            sender: sender.clone(),
            recipient: recipient.clone(),
            assets: assets.clone(),
            deadline,
        },
    );
}

pub fn escrow_released(env: &Env, escrow_id: u64, recipient: &Address, assets: &Vec<AssetAmount>) {
    emit_for(
        env,
        topic::ESCROW,
        symbol_short!("released"),
        escrow_id,
        (recipient.clone(), assets.clone()),
    );
    publish(
        env,
        ContractEvent::EscrowReleased {
            escrow_id,
            recipient: recipient.clone(),
            assets: assets.clone(),
        },
    );
}

pub fn escrow_refunded(env: &Env, escrow_id: u64, sender: &Address, assets: &Vec<AssetAmount>) {
    emit_for(
        env,
        topic::ESCROW,
        symbol_short!("refunded"),
        escrow_id,
        (sender.clone(), assets.clone()),
    );
    publish(
        env,
        ContractEvent::EscrowRefunded {
            escrow_id,
            sender: sender.clone(),
            assets: assets.clone(),
        },
    );
}

pub fn escrow_funds_released(env: &Env, escrow_id: u64, recipient: &Address, amount: i128) {
    publish_escrow_settlement(env, ESCROW_FUNDS_RELEASED, escrow_id, recipient, amount);
    emit_release(env, escrow_id, recipient, amount);
}

/// `EscrowFundsRefunded` — topic `("escrow", "fund_ref", escrow_id)`, data
/// [`EscrowSettlement`].
///
/// Published on every path that returns an escrow's held funds to its sender
/// (timed-out refund, time-lock refund, pre-deadline cancel and post-grace
/// reclaim).
pub fn escrow_funds_refunded(env: &Env, escrow_id: u64, recipient: &Address, amount: i128) {
    publish_escrow_settlement(env, ESCROW_FUNDS_REFUNDED, escrow_id, recipient, amount);
    emit_refund(env, escrow_id, recipient, amount);
}

/// Published when an escrow is emergency-cancelled by an authorized caller.
pub fn escrow_emergency_cancelled(env: &Env, escrow_id: u64, caller: &Address) {
    emit_for(
        env,
        topic::ESCROW,
        symbol_short!("em_cancel"),
        escrow_id,
        caller.clone(),
    );
}

/// `EscrowExpired` — topic `("EscrowExpired",)`, data [`EscrowExpiration`].
///
/// Published by `escrow::expire` when a keeper marks a timed-out escrow and by
/// `escrow::cleanup_expired` when the remaining custody is refunded and the
/// escrow's ledger entries are removed (Issue #521).
pub fn escrow_expired(env: &Env, escrow_id: u64, sender: &Address, amount: i128) {
    publish(
        env,
        ContractEvent::EscrowExpired {
            expiration: EscrowExpiration {
                escrow_id,
                sender: sender.clone(),
                amount,
                expired_at: env.ledger().timestamp(),
            },
        },
    );
}

fn publish_escrow_settlement(
    env: &Env,
    action: Symbol,
    escrow_id: u64,
    recipient: &Address,
    amount: i128,
) {
    emit_for(
        env,
        topic::ESCROW,
        action,
        escrow_id,
        EscrowSettlement {
            escrow_id,
            recipient: recipient.clone(),
            amount,
            timestamp: env.ledger().timestamp(),
        },
    );
}

// ---------------------------------------------------------------------------
// Standardized event schemas across treasury and escrow (Issue #457)
// ---------------------------------------------------------------------------

/// Standardized deposit event payload (Issue #457).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandardDepositEvent {
    pub from: Address,
    pub asset: Address,
    pub amount: i128,
    pub balance: i128,
    pub timestamp: u64,
}

/// Standardized withdrawal event payload (Issue #457).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandardWithdrawEvent {
    pub to: Address,
    pub asset: Address,
    pub amount: i128,
    pub balance: i128,
    pub timestamp: u64,
}

/// Standardized release event payload (Issue #457).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandardReleaseEvent {
    pub id: u64,
    pub recipient: Address,
    pub amount: i128,
    pub timestamp: u64,
}

/// Standardized refund event payload (Issue #457).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandardRefundEvent {
    pub id: u64,
    pub recipient: Address,
    pub amount: i128,
    pub timestamp: u64,
}

/// Standardized deposit event emission (Issue #457).
pub fn emit_deposit(env: &Env, from: &Address, asset: &Address, amount: i128, balance: i128) {
    let timestamp = env.ledger().timestamp();
    env.events().publish(
        (symbol_short!("deposit"),),
        StandardDepositEvent {
            from: from.clone(),
            asset: asset.clone(),
            amount,
            balance,
            timestamp,
        },
    );
}

/// Standardized withdrawal event emission (Issue #457).
pub fn emit_withdraw(env: &Env, to: &Address, asset: &Address, amount: i128, balance: i128) {
    let timestamp = env.ledger().timestamp();
    env.events().publish(
        (symbol_short!("withdraw"),),
        StandardWithdrawEvent {
            to: to.clone(),
            asset: asset.clone(),
            amount,
            balance,
            timestamp,
        },
    );
}

/// Standardized release event emission (Issue #457).
pub fn emit_release(env: &Env, id: u64, recipient: &Address, amount: i128) {
    let timestamp = env.ledger().timestamp();
    env.events().publish(
        (symbol_short!("release"),),
        StandardReleaseEvent {
            id,
            recipient: recipient.clone(),
            amount,
            timestamp,
        },
    );
}

/// Standardized refund event emission (Issue #457).
pub fn emit_refund(env: &Env, id: u64, recipient: &Address, amount: i128) {
    let timestamp = env.ledger().timestamp();
    env.events().publish(
        (symbol_short!("refund"),),
        StandardRefundEvent {
            id,
            recipient: recipient.clone(),
            amount,
            timestamp,
        },
    );
}

/// `ProposalCreated` — topic `("proposal", "created")`.
pub fn proposal_created(env: &Env, proposal_id: u64, proposer: &Address) {
    emit(
        env,
        topic::PROPOSAL,
        symbol_short!("created"),
        (proposal_id, proposer.clone()),
    );
}

/// `ProposalApproved` — topic `("proposal", "approved")`.
pub fn proposal_approved(env: &Env, proposal_id: u64, approver: &Address, approvals: u32) {
    proposal_cast(env, proposal_id, approver, approvals);
}

/// `ProposalExecuted` — topic `("proposal", "executed")`.
///
/// Published once a proposal's approval weight met the threshold and it was
/// marked executed. The proposal id is the whole payload: execution is
/// terminal and the id is never reused, so it is also the replay marker.
pub fn proposal_executed(env: &Env, proposal_id: u64) {
    emit(env, topic::PROPOSAL, symbol_short!("executed"), proposal_id);
}

/// Topic action of the proposal lifecycle events (Issue #584).
pub const PROPOSAL_LIFECYCLE: Symbol = symbol_short!("lifecycle");

/// Lifecycle stage carried by [`ProposalLifecycle::stage`]: the proposal was
/// created.
pub const PROPOSAL_STAGE_CREATED: Symbol = symbol_short!("created");
/// Lifecycle stage: a signer approved the proposal.
pub const PROPOSAL_STAGE_APPROVED: Symbol = symbol_short!("approved");
/// Lifecycle stage: the proposal was executed.
pub const PROPOSAL_STAGE_EXECUTED: Symbol = symbol_short!("executed");

/// Typed payload of the proposal lifecycle events (Issue #584).
///
/// One schema covers creation, approval and execution, so an indexer can
/// follow a proposal through its whole life by decoding a single struct:
///
/// * `proposal_id` — the proposal, also published as the third topic;
/// * `actor` — the proposer, approver or executor, by stage;
/// * `stage` — one of [`PROPOSAL_STAGE_CREATED`], [`PROPOSAL_STAGE_APPROVED`]
///   or [`PROPOSAL_STAGE_EXECUTED`];
/// * `approval_weight` / `threshold` — the live tally and the weight it is
///   measured against at that moment;
/// * `executed` — the proposal's execution status after the transition.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalLifecycle {
    pub proposal_id: u64,
    pub actor: Address,
    pub stage: Symbol,
    pub approval_weight: u32,
    pub threshold: u32,
    pub executed: bool,
}

fn proposal_lifecycle(
    env: &Env,
    stage: Symbol,
    proposal_id: u64,
    actor: &Address,
    approval_weight: u32,
    threshold: u32,
    executed: bool,
) {
    emit_for(
        env,
        topic::PROPOSAL,
        PROPOSAL_LIFECYCLE,
        proposal_id,
        ProposalLifecycle {
            proposal_id,
            actor: actor.clone(),
            stage,
            approval_weight,
            threshold,
            executed,
        },
    );
}

/// `ProposalLifecycle` (created) — topic `("proposal", "lifecycle", id)`.
/// Published alongside [`proposal_created`] once the proposal is stored;
/// `approval_weight` already includes the proposer's own weight.
pub fn proposal_lifecycle_created(
    env: &Env,
    proposal_id: u64,
    proposer: &Address,
    approval_weight: u32,
    threshold: u32,
) {
    proposal_lifecycle(
        env,
        PROPOSAL_STAGE_CREATED,
        proposal_id,
        proposer,
        approval_weight,
        threshold,
        false,
    );
}

/// `ProposalLifecycle` (approved) — topic `("proposal", "lifecycle", id)`.
/// Published alongside [`proposal_approved`] for every recorded approval.
pub fn proposal_lifecycle_approved(
    env: &Env,
    proposal_id: u64,
    approver: &Address,
    approval_weight: u32,
    threshold: u32,
) {
    proposal_lifecycle(
        env,
        PROPOSAL_STAGE_APPROVED,
        proposal_id,
        approver,
        approval_weight,
        threshold,
        false,
    );
}

/// `ProposalLifecycle` (executed) — topic `("proposal", "lifecycle", id)`.
/// Published alongside [`proposal_executed`] once the proposal is marked
/// executed; `executed` is always `true`.
pub fn proposal_lifecycle_executed(
    env: &Env,
    proposal_id: u64,
    executor: &Address,
    approval_weight: u32,
    threshold: u32,
) {
    proposal_lifecycle(
        env,
        PROPOSAL_STAGE_EXECUTED,
        proposal_id,
        executor,
        approval_weight,
        threshold,
        true,
    );
}

/// `BudgetExceeded` — topic `("budget", "exceeded")`.
pub fn budget_exceeded(env: &Env, budget_id: &String, requested: i128, remaining: i128) {
    emit(
        env,
        topic::BUDGET,
        symbol_short!("exceeded"),
        (budget_id.clone(), requested, remaining),
    );
}

/// `BudgetExhausted` — topic `("budget", "exhausted")`.
///
/// Published by a *successful* spend that leaves the current period with no
/// headroom (`remaining <= 0`). Unlike [`budget_exceeded`], which accompanies a
/// refused spend whose invocation reverts (and whose events are therefore
/// discarded by the host), this event is durable: an indexer sees the moment a
/// budget ran dry. `token` is `None` for the budget-level allowance and
/// `Some(asset)` for a per-asset limit.
pub fn budget_exhausted(
    env: &Env,
    budget_id: &String,
    token: Option<Address>,
    spent: i128,
    capacity: i128,
) {
    emit(
        env,
        topic::BUDGET,
        symbol_short!("exhausted"),
        (budget_id.clone(), token, spent, capacity),
    );
}

/// Utilization levels, in basis points of a budget's effective ceiling, at
/// which [`budget_utilization_warning`] fires (Issue #440): 80% and 95%.
/// Ordered ascending.
pub const BUDGET_UTILIZATION_WARNING_BPS: [i128; 2] = [8_000, 9_500];

/// Topic action of [`budget_utilization_warning`].
pub const BUDGET_UTILIZATION_WARNING: Symbol = symbol_short!("warning");

/// Typed payload of [`budget_utilization_warning`] (Issue #440).
///
/// * `budget_id` — the budget whose utilization crossed a warning level;
/// * `threshold_bps` — the highest level in
///   [`BUDGET_UTILIZATION_WARNING_BPS`] the spend crossed;
/// * `spent` — the period's spend counter after the spend;
/// * `ceiling` — the effective ceiling the level is measured against (base
///   limit plus rollover credit, less any carried deficit);
/// * `window_start` — start of the period the warning belongs to.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BudgetUtilizationWarning {
    pub budget_id: String,
    pub threshold_bps: i128,
    pub spent: i128,
    pub ceiling: i128,
    pub window_start: u64,
}

/// `BudgetUtilizationWarning` — topic `("budget", "warning")`, data
/// [`BudgetUtilizationWarning`] (Issue #440).
///
/// Published by a *successful* spend whose new utilization reaches a level in
/// [`BUDGET_UTILIZATION_WARNING_BPS`] that the period had not reached before,
/// so an indexer or supervisor sees the budget approaching its ceiling before
/// a spend is refused. Fires at most once per level per period.
pub fn budget_utilization_warning(env: &Env, warning: BudgetUtilizationWarning) {
    emit(env, topic::BUDGET, BUDGET_UTILIZATION_WARNING, warning);
}

/// `BudgetReplenished` — topic `("budget", "replenish")`.
///
/// Published whenever fresh allowance becomes spendable: a period rollover
/// that re-arms the window, or an explicit owner top-up. `available` is the
/// headroom the budget (or per-asset limit, when `token` is `Some`) holds
/// immediately afterwards.
pub fn budget_replenished(env: &Env, budget_id: &String, token: Option<Address>, available: i128) {
    budget_refilled(env, budget_id, token, available);
}

/// `PolicyViolation` — topic `("policy", "violation")`.
pub fn policy_violation(env: &Env, policy_id: &String, reason: Symbol) {
    emit(
        env,
        topic::POLICY,
        symbol_short!("violation"),
        (policy_id.clone(), reason),
    );
}

/// `PolicyApproved` (Issue #774) — the allowed counterpart of
/// [`policy_violation`]: published once a transfer has cleared every policy
/// gate, so a consumer can observe every evaluated transaction rather than
/// only its refusals.
pub fn policy_approved(
    env: &Env,
    policy_id: &String,
    asset: &Address,
    recipient: &Address,
    amount: i128,
) {
    publish(
        env,
        ContractEvent::PolicyApproved {
            policy_id: policy_id.clone(),
            asset: asset.clone(),
            recipient: recipient.clone(),
            amount,
        },
    );
}

/// Topic action of [`policy_violation_detailed`] (Issue #621).
pub const POLICY_VIOLATION_DETAIL: Symbol = symbol_short!("viol_dtl");

/// Typed payload of [`policy_violation_detailed`] (Issue #621).
///
/// Carries the parameters of the specific transaction a rule rejected, so an
/// off-chain indexer or monitoring dashboard can audit *why* a spend was
/// blocked without re-deriving it from the reverted call's arguments (which
/// Soroban discards along with every other event of a failed invocation —
/// this is why the emitting call site must be on a non-reverting path, or
/// must publish before returning the error, same as every other policy
/// violation event in this module).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyViolationDetail {
    /// The policy that evaluated the transaction and refused it.
    pub policy_id: String,
    /// The `UPPER_SNAKE_CASE`-style sub-reason naming the rule that denied the
    /// request (e.g. `not_whitelisted`, `above_agent_tx_limit`).
    pub reason: Symbol,
    /// The asset the attempted transfer would have moved.
    pub asset: Address,
    /// The recipient the attempted transfer would have paid.
    pub recipient: Address,
    /// The amount the attempted transfer would have moved.
    pub amount: i128,
    /// The ledger timestamp the refusal was decided at.
    pub rejected_at: u64,
}

/// `PolicyViolationDetail` — topic `("policy", "viol_dtl", policy_id)`, data
/// [`PolicyViolationDetail`] (Issue #621).
///
/// A richer companion to [`policy_violation`]: where that event carries only
/// the policy id and the reason symbol, this one also names the attempted
/// transaction parameters (asset, recipient, amount) so off-chain indexers and
/// UI clients get immediate, structured visibility into exactly what was
/// rejected and why, without decoding anything beyond this single payload.
pub fn policy_violation_detailed(
    env: &Env,
    policy_id: &String,
    reason: Symbol,
    asset: &Address,
    recipient: &Address,
    amount: i128,
) {
    emit_for(
        env,
        topic::POLICY,
        POLICY_VIOLATION_DETAIL,
        policy_id.clone(),
        PolicyViolationDetail {
            policy_id: policy_id.clone(),
            reason,
            asset: asset.clone(),
            recipient: recipient.clone(),
            amount,
            rejected_at: env.ledger().timestamp(),
        },
    );
}

/// Emit a `PolicyCreated` event when a new policy is registered.
pub fn policy_created(env: &Env, policy_id: &String, owner: &Address) {
    publish(
        env,
        ContractEvent::PolicyCreated {
            policy_id: policy_id.clone(),
            owner: owner.clone(),
        },
    );
}

/// Emit a `PolicyModified` event when a policy configuration is changed.
pub fn policy_modified(env: &Env, policy_id: &String, action: Symbol, modified_by: &Address) {
    publish(
        env,
        ContractEvent::PolicyModified {
            policy_id: policy_id.clone(),
            action,
            modified_by: modified_by.clone(),
        },
    );
}

/// Emit a `PolicyRevoked` event when a policy rule or configuration item is removed.
pub fn policy_revoked(
    env: &Env,
    policy_id: &String,
    item_type: Symbol,
    item_id: &String,
    revoked_by: &Address,
) {
    publish(
        env,
        ContractEvent::PolicyRevoked {
            policy_id: policy_id.clone(),
            item_type,
            item_id: item_id.clone(),
            revoked_by: revoked_by.clone(),
        },
    );
}

/// Emit a `PolicyThresholdUpdated` event when spending limits or allowances change.
pub fn policy_threshold_updated(
    env: &Env,
    policy_id: &String,
    asset: &Address,
    old_limit: i128,
    new_limit: i128,
    updated_by: &Address,
) {
    publish(
        env,
        ContractEvent::PolicyThresholdUpdated {
            policy_id: policy_id.clone(),
            asset: asset.clone(),
            old_limit,
            new_limit,
            updated_by: updated_by.clone(),
        },
    );
}

/// `TreasuryCreated` — topic `("treasury", "created")`.
pub fn treasury_created(env: &Env, org: &String, admin: &Address) {
    emit(
        env,
        topic::TREASURY,
        symbol_short!("created"),
        (org.clone(), admin.clone()),
    );
}

/// `AllowanceSet` — topic `("treasury", "allow_set")`.
///
/// Published when a withdrawal allowance is created or replaced. The payload
/// ends with the ledger timestamp — the convention standardized for treasury
/// and policy events in Issue #222 — so an indexer can order allowance
/// changes without correlating ledger metadata (the same convention is used
/// by [`allowance_consumed`] and [`allowance_removed`]).
pub fn allowance_set(
    env: &Env,
    agent: &Address,
    recipient: &Address,
    asset: &Address,
    limit: i128,
    expires_at: u64,
) {
    emit(
        env,
        topic::TREASURY,
        symbol_short!("allow_set"),
        (
            agent.clone(),
            recipient.clone(),
            asset.clone(),
            limit,
            expires_at,
            env.ledger().timestamp(),
        ),
    );
}

/// `AllowanceConsumed` — topic `("treasury", "allow_use")`.
///
/// Published when a spend consumes part of a withdrawal allowance: `amount` is
/// what this movement consumed, and the payload ends with the ledger
/// timestamp (Issue #222).
pub fn allowance_consumed(
    env: &Env,
    agent: &Address,
    recipient: &Address,
    asset: &Address,
    amount: i128,
) {
    emit(
        env,
        topic::TREASURY,
        symbol_short!("allow_use"),
        (
            agent.clone(),
            recipient.clone(),
            asset.clone(),
            amount,
            env.ledger().timestamp(),
        ),
    );
}

/// `AllowanceRemoved` — topic `("treasury", "allow_rem")`.
///
/// Published when a withdrawal allowance is revoked, mirroring the policy
/// contract's `allow_rem` topic and ending with the ledger timestamp
/// (Issue #222).
pub fn allowance_removed(env: &Env, agent: &Address, recipient: &Address, asset: &Address) {
    emit(
        env,
        topic::TREASURY,
        symbol_short!("allow_rem"),
        (
            agent.clone(),
            recipient.clone(),
            asset.clone(),
            env.ledger().timestamp(),
        ),
    );
}

/// Construct a `Symbol` reason code from a static name (used as event payloads
/// for policy/budget violations) so all call sites share one construction path.
pub fn reason(env: &Env, name: &str) -> Symbol {
    Symbol::new(env, name)
}

/// `UpgradeProposed` — topic `("version", "proposed")`. Published when an
/// org owner or admin proposes a version upgrade for a module kind.
pub fn upgrade_proposed(env: &Env, kind: ModuleKind, version: u32, wasm_hash: &BytesN<32>) {
    emit(
        env,
        topic::VERSION,
        symbol_short!("proposed"),
        (kind, version, wasm_hash.clone()),
    );
}

/// `UpgradeRejected` — topic `("version", "rejected")`. Published when a
/// pending upgrade proposal is rejected (or withdrawn by its proposer).
pub fn upgrade_rejected(env: &Env, kind: ModuleKind, version: u32, wasm_hash: &BytesN<32>) {
    emit(
        env,
        topic::VERSION,
        symbol_short!("rejected"),
        (kind, version, wasm_hash.clone()),
    );
}

/// `UpgradeCommitted` — topic `("version", "committed")`. Published when a
/// proposed upgrade is committed into the version table.
pub fn upgrade_committed(
    env: &Env,
    kind: ModuleKind,
    version: u32,
    wasm_hash: &BytesN<32>,
    address: &Address,
) {
    emit(
        env,
        topic::VERSION,
        symbol_short!("committed"),
        (kind, version, wasm_hash.clone(), address.clone()),
    );
}

/// `RegistryUpgradeValidated` — the structured event for an owner-authorized
/// monotonic version pre-flight (Issue #445). Published alongside the canonical
/// single-topic form so indexers using either schema see the same decision.
pub fn registry_upgrade_validated(
    env: &Env,
    org: String,
    kind: ModuleKind,
    from_version: u32,
    to_version: u32,
    actor: Address,
) {
    publish(
        env,
        ContractEvent::RegistryUpgradeValidated {
            org,
            kind,
            from_version,
            to_version,
            actor,
        },
    );
}

/// `WalletBatchExecuted` — topic `("wallet", "batch")`.
pub fn wallet_batch_executed(env: &Env, wallet_id: u64, call_count: u32) {
    emit(
        env,
        topic::WALLET,
        symbol_short!("batch"),
        (wallet_id, call_count),
    );
}

/// Topic action of [`budget_window_rolled`].
pub const BUDGET_WINDOW_ROLLED: Symbol = symbol_short!("win_roll");

/// Typed payload of [`budget_window_rolled`] (Issue #495).
///
/// * `budget_id` — the budget whose spending window rolled over;
/// * `periods` — whole windows settled by this rollover (`> 1` when the
///   budget sat idle across several windows);
/// * `previous_spent` — the spend counter of the window that just closed,
///   reset to zero by the rollover;
/// * `window_start` / `window_end` — the new active window, half-open
///   `[window_start, window_end)`;
/// * `timestamp` — ledger time of the rollover (payload-ends-with-timestamp
///   convention from Issue #222).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BudgetWindowRollover {
    pub budget_id: String,
    pub periods: u64,
    pub previous_spent: i128,
    pub window_start: u64,
    pub window_end: u64,
    pub timestamp: u64,
}

/// `BudgetWindowRolled` — topic `("budget", "win_roll")`, data
/// [`BudgetWindowRollover`] (Issue #495).
///
/// Published whenever a recurring budget's spending window lapses and its
/// counters reset for the new window — lazily, by the first spend or keeper
/// call that observes the boundary.
pub fn budget_window_rolled(
    env: &Env,
    budget_id: &String,
    periods: u64,
    previous_spent: i128,
    window_start: u64,
    window_end: u64,
) {
    emit(
        env,
        topic::BUDGET,
        BUDGET_WINDOW_ROLLED,
        BudgetWindowRollover {
            budget_id: budget_id.clone(),
            periods,
            previous_spent,
            window_start,
            window_end,
            timestamp: env.ledger().timestamp(),
        },
    );
}

/// Topic action of [`proposal_state_changed`].
pub const PROPOSAL_STATE_CHANGED: Symbol = symbol_short!("state");

/// Typed payload of [`proposal_state_changed`] (Issue #497).
///
/// `from` / `to` are the `u32` discriminants of the proposal lifecycle enum
/// (`astroid_interfaces::proposal::ProposalState`), which this crate cannot
/// name without a dependency cycle.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalTransition {
    pub proposal_id: u64,
    pub from: u32,
    pub to: u32,
    pub timestamp: u64,
}

/// `ProposalStateChanged` — topic `("proposal", "state", proposal_id)`, data
/// [`ProposalTransition`] (Issue #497).
///
/// Published on every lifecycle transition of a proposal, alongside the
/// transition-specific event (`approved`, `executed`, ...), so an indexer can
/// follow the state machine from one stream.
pub fn proposal_state_changed(env: &Env, proposal_id: u64, from: u32, to: u32) {
    emit_for(
        env,
        topic::PROPOSAL,
        PROPOSAL_STATE_CHANGED,
        proposal_id,
        ProposalTransition {
            proposal_id,
            from,
            to,
            timestamp: env.ledger().timestamp(),
        },
    );
}

/// Topic action of [`policy_rule_denied`].
pub const POLICY_RULE_DENIED: Symbol = symbol_short!("rule_deny");

/// `PolicyRuleDenied` — topic `("policy", "rule_deny", policy_id)`, data
/// `(rule_index, leaf_op, sub_reason)` (Issue #494).
///
/// Published when a composite policy rule refuses a transaction, naming which
/// rule (`u32::MAX` for the policy's single composite tree, otherwise the
/// rule-stack index), the `u32` discriminant of the leaf that decided it, and
/// a stable sub-reason symbol.
pub fn policy_rule_denied(
    env: &Env,
    policy_id: &String,
    rule_index: u32,
    leaf_op: u32,
    sub_reason: Symbol,
) {
    emit_for(
        env,
        topic::POLICY,
        POLICY_RULE_DENIED,
        policy_id.clone(),
        (rule_index, leaf_op, sub_reason),
    );
}

// ---------------------------------------------------------------------------
// Wallet policy evaluation failures (Issue #504)
// ---------------------------------------------------------------------------

/// Typed payload of the standardized wallet policy-failure event (Issue #504).
///
/// Published by the wallet whenever its pre-execution policy gate refuses an
/// outbound movement, so off-chain monitoring sees one concise, uniform record
/// per refusal regardless of which rule fired:
///
/// * `agent` — the account that attempted the movement (the AI agent's key;
///   also carried as the third topic so a subscriber can follow one agent
///   without decoding payloads);
/// * `wallet_id` — the wallet the movement would have debited;
/// * `policy_id` — the policy envelope that was evaluated (`"active"` for the
///   wallet's standing gate, or a batch action's own `policy_id`);
/// * `reason` — the `UPPER_SNAKE_CASE` wire name of the refusal
///   ([`crate::errors::Error::wire_name`]), e.g. `POLICY_DENIED`, or
///   `POLICY_UNAVAILABLE` when the policy contract could not be invoked;
/// * `code` — the numeric contract error code matching `reason`;
/// * `timestamp` — the ledger timestamp, following the
///   payload-ends-with-timestamp convention from Issue #222.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyViolationEvent {
    pub agent: Address,
    pub wallet_id: u64,
    pub policy_id: String,
    pub reason: Symbol,
    pub code: u32,
    pub timestamp: u64,
}

/// Topic category symbol of [`wallet_policy_violation`].
pub const WALLET_TOPIC: Symbol = symbol_short!("wallet");
/// Topic action symbol of [`wallet_policy_violation`].
pub const POLICY_VIOLATION_ACTION: Symbol = symbol_short!("pol_viol");

/// `WalletPolicyViolation` — topic `("wallet", "pol_viol", agent)`, data
/// [`PolicyViolationEvent`].
///
/// Note on durability: Soroban rolls back every event of an invocation that
/// returns an error. The wallet therefore publishes this both on its reverting
/// spend paths (visible in simulation / diagnostic traces) and on the
/// non-reverting `evaluate_policy` pre-flight entrypoint, whose event is
/// committed on-chain.
pub fn wallet_policy_violation(env: &Env, event: &PolicyViolationEvent) {
    env.events().publish(
        (WALLET_TOPIC, POLICY_VIOLATION_ACTION, event.agent.clone()),
        event.clone(),
    );
}

// ---------------------------------------------------------------------------
// Multisig batch confirmations (Issue #501)
// ---------------------------------------------------------------------------

/// `ProposalBatchApproved` — topic `("proposal", "batch_apr")`, data
/// `(approvals, proposal_ids, timestamp)`.
///
/// One concise event per batched confirmation call: `approvals` is the number
/// of (signer, proposal) confirmations recorded and `proposal_ids` lists the
/// proposals they touched, in batch order (duplicates collapsed). Per-proposal
/// `("proposal", "approved")` events are still published so existing indexers
/// keep their running tallies.
pub fn proposal_batch_approved(env: &Env, approvals: u32, proposal_ids: Vec<u64>) {
    let topics = (symbol_short!("proposal"), symbol_short!("batch_apr"));
    env.events()
        .publish(topics, (approvals, proposal_ids, env.ledger().timestamp()));
}

// ---------------------------------------------------------------------------
// Treasury sub-allocations and emergency sweep (Issue #502)
// ---------------------------------------------------------------------------

/// `AllocationLimitSet` — topic `("treasury", "alloc_cap")`, data
/// `(category, asset, max_amount, timestamp)`.
pub fn treasury_allocation_limit_set(env: &Env, category: &Symbol, asset: &Address, max: i128) {
    let topics = (symbol_short!("treasury"), symbol_short!("alloc_cap"));
    env.events().publish(
        topics,
        (
            category.clone(),
            asset.clone(),
            max,
            env.ledger().timestamp(),
        ),
    );
}

/// `AllocationChanged` — topic `("treasury", action)` where `action` is
/// `alloc` (reserve) or `dealloc` (release), data
/// `(category, asset, amount, reserved_after, timestamp)`.
pub fn treasury_allocation_changed(
    env: &Env,
    action: Symbol,
    category: &Symbol,
    asset: &Address,
    amount: i128,
    reserved_after: i128,
) {
    let topics = (symbol_short!("treasury"), action);
    env.events().publish(
        topics,
        (
            category.clone(),
            asset.clone(),
            amount,
            reserved_after,
            env.ledger().timestamp(),
        ),
    );
}

/// `RecoveryAddressSet` — topic `("treasury", "recov_set")`, data
/// `(recovery, actor, timestamp)`.
pub fn treasury_recovery_set(env: &Env, recovery: &Address, actor: &Address) {
    let topics = (symbol_short!("treasury"), symbol_short!("recov_set"));
    env.events().publish(
        topics,
        (recovery.clone(), actor.clone(), env.ledger().timestamp()),
    );
}

/// `EmergencySweep` — topic `("treasury", "em_sweep", asset)`, data
/// `(actor, recovery, amount, timestamp)`. Published once per swept asset.
pub fn treasury_emergency_sweep(
    env: &Env,
    actor: &Address,
    recovery: &Address,
    asset: &Address,
    amount: i128,
) {
    let topics = (
        symbol_short!("treasury"),
        symbol_short!("em_sweep"),
        asset.clone(),
    );
    env.events().publish(
        topics,
        (
            actor.clone(),
            recovery.clone(),
            amount,
            env.ledger().timestamp(),
        ),
    );
}

/// `BalanceSnapshotCreated` — topic `("treasury", "snap_new")`, data `(id, created_at)`.
pub fn treasury_balance_snapshot_created(env: &Env, id: u64, created_at: u64) {
    env.events().publish(
        (symbol_short!("treasury"), symbol_short!("snap_new")),
        (id, created_at),
    );
}

/// `BalanceSnapshotVerified` — topic `("treasury", "snap_ok")`, data `(id, all_valid)`.
pub fn treasury_balance_snapshot_verified(env: &Env, id: u64, all_valid: bool) {
    env.events().publish(
        (symbol_short!("treasury"), symbol_short!("snap_ok")),
        (id, all_valid),
    );
}

/// `ReconciliationDiscrepancy` — topic `("treasury", "discrepancy", asset)`, data `(id, balance, recorded, liability)`.
pub fn treasury_reconciliation_discrepancy(
    env: &Env,
    id: u64,
    asset: &Address,
    balance: i128,
    recorded: i128,
    liability: i128,
) {
    env.events().publish(
        (
            symbol_short!("treasury"),
            symbol_short!("snap_diff"),
            asset.clone(),
        ),
        (id, balance, recorded, liability),
    );
}

// ---------------------------------------------------------------------------
// Deposit tracking (Issue #520)
// ---------------------------------------------------------------------------

/// `DepositRecorded` — typed topic `("DepositRecorded",)` carrying a
/// [`DepositRecorded`] payload, plus the legacy tuple topic
/// `("treasury", "deposit")` with `(org, from, asset, amount, balance,
/// timestamp)` for dashboards that predate the typed layer.
///
/// Both use the standard Soroban event encoding: topics are symbols, the data
/// tuple is a single `contracttype`-compatible value, and the timestamp comes
/// from the deterministic ledger clock rather than the caller.
pub fn deposit_recorded(
    env: &Env,
    org: &String,
    from: &Address,
    asset: &Address,
    amount: i128,
    balance: i128,
) {
    let recorded_at = env.ledger().timestamp();
    let record = DepositRecorded {
        org: org.clone(),
        from: from.clone(),
        asset: asset.clone(),
        amount,
        balance,
        recorded_at,
    };
    publish(env, ContractEvent::DepositRecorded { record });
    env.events().publish(
        (symbol_short!("treasury"), symbol_short!("deposit")),
        (
            org.clone(),
            from.clone(),
            asset.clone(),
            amount,
            balance,
            recorded_at,
        ),
    );
}

// ---------------------------------------------------------------------------
// Core protocol action builders (Issue #529)
// ---------------------------------------------------------------------------
//
// Every core state transition in wallet, budget and proposal goes through one
// of the builders below. They are the single place that fixes an action's
// topic spelling and its payload field order, so an indexer sees the same
// schema regardless of which contract emitted the event. All helpers are thin
// wrappers around [`emit`] / [`emit_for`] / [`publish`]: they add no runtime
// work, perform no storage lookups, and emit exactly the wire events the
// contracts emitted before, keeping payloads as small as they were.

/// Topic action of [`budget_refilled`] — the canonical refill spelling.
pub const BUDGET_REPLENISHED: Symbol = symbol_short!("replenish");
/// Topic action of [`proposal_cast`] / [`proposal_approved`].
pub const PROPOSAL_APPROVED: Symbol = symbol_short!("approved");
/// Topic action of [`wallet_org_set`].
pub const WALLET_ORG_SET: Symbol = symbol_short!("org");

// -- Wallet ----------------------------------------------------------------

/// `WalletCreated` — canonical single-topic builder for wallet creation.
pub fn wallet_created(env: &Env, wallet_id: u64, owner: &Address) {
    publish(
        env,
        ContractEvent::WalletCreated {
            wallet_id,
            owner: owner.clone(),
        },
    );
}

/// `WalletStateChanged` — canonical single-topic builder for a lifecycle move.
pub fn wallet_state_changed(env: &Env, wallet_id: u64, state: Symbol) {
    publish(env, ContractEvent::WalletStateChanged { wallet_id, state });
}

/// `WalletPaused` — canonical builder for tripping the circuit breaker.
pub fn wallet_paused(env: &Env, by: &Address) {
    publish(env, ContractEvent::WalletPaused { by: by.clone() });
}

/// `WalletUnpaused` — canonical builder for resetting the circuit breaker.
pub fn wallet_unpaused(env: &Env, by: &Address) {
    publish(env, ContractEvent::WalletUnpaused { by: by.clone() });
}

/// `WalletGuardianChanged` — canonical builder for guardian designation.
pub fn wallet_guardian_changed(env: &Env, guardian: &Address) {
    publish(
        env,
        ContractEvent::WalletGuardianChanged {
            guardian: guardian.clone(),
        },
    );
}

/// One builder for both wallet policy-gate modifications.
///
/// `Some(policy)` publishes `WalletPolicyConfigured`, `None` publishes
/// `WalletPolicyCleared`. Callers never pick the variant themselves, so the
/// "wire vs unwired" fact cannot be encoded under two different schemas.
pub fn wallet_policy_modified(env: &Env, policy: Option<&Address>) {
    match policy {
        Some(policy) => publish(
            env,
            ContractEvent::WalletPolicyConfigured {
                policy: policy.clone(),
            },
        ),
        None => publish(env, ContractEvent::WalletPolicyCleared),
    }
}

/// `WalletPolicyBypassChanged` — canonical builder for exemption flips.
pub fn wallet_policy_bypass_changed(env: &Env, wallet_id: u64, bypass: bool) {
    publish(
        env,
        ContractEvent::WalletPolicyBypassChanged { wallet_id, bypass },
    );
}

/// `WalletFunded` — canonical builder for value credited to a wallet.
pub fn wallet_funded(env: &Env, wallet_id: u64, from: &Address, asset: &Address, amount: i128) {
    publish(
        env,
        ContractEvent::WalletFunded {
            wallet_id,
            from: from.clone(),
            asset: asset.clone(),
            amount,
        },
    );
}

/// `WalletWithdrawn` — canonical builder for value leaving a wallet.
pub fn wallet_withdrawn(env: &Env, wallet_id: u64, to: &Address, asset: &Address, amount: i128) {
    publish(
        env,
        ContractEvent::WalletWithdrawn {
            wallet_id,
            to: to.clone(),
            asset: asset.clone(),
            amount,
        },
    );
}

/// `WalletPolicyChecked` — canonical builder for a passing policy gate.
pub fn wallet_policy_checked(env: &Env, wallet_id: u64, asset: &Address, amount: i128) {
    publish(
        env,
        ContractEvent::WalletPolicyChecked {
            wallet_id,
            asset: asset.clone(),
            amount,
        },
    );
}

/// `WalletBatchValidated` — one canonical builder per validated batch.
pub fn wallet_batch_validated(
    env: &Env,
    wallet_id: u64,
    executed: u32,
    total_amount: i128,
    budget_remaining: i128,
) {
    publish(
        env,
        ContractEvent::WalletBatchValidated {
            wallet_id,
            executed,
            total_amount,
            budget_remaining,
        },
    );
}

/// `WalletModuleWired` — canonical builder for supporting-module wiring.
pub fn wallet_module_wired(env: &Env, module: Symbol, address: &Address) {
    publish(
        env,
        ContractEvent::WalletModuleWired {
            module,
            address: address.clone(),
        },
    );
}

/// `WalletAssetBudgetSet` — canonical builder for per-asset budget binding.
pub fn wallet_asset_budget_set(env: &Env, asset: &Address, budget_id: &String) {
    publish(
        env,
        ContractEvent::WalletAssetBudgetSet {
            asset: asset.clone(),
            budget_id: budget_id.clone(),
        },
    );
}

/// `WalletRoleChanged` — canonical builder for grants and revocations.
pub fn wallet_role_changed(
    env: &Env,
    wallet_id: u64,
    account: &Address,
    role: Option<Symbol>,
    action: Symbol,
) {
    publish(
        env,
        ContractEvent::WalletRoleChanged {
            wallet_id,
            account: account.clone(),
            role,
            action,
        },
    );
}

/// `WalletVelocityLimitSet` — canonical builder for velocity ceilings.
pub fn wallet_velocity_limit_set(
    env: &Env,
    wallet_id: u64,
    asset: &Address,
    max_amount: i128,
    window_seconds: u64,
) {
    publish(
        env,
        ContractEvent::WalletVelocityLimitSet {
            wallet_id,
            asset: asset.clone(),
            max_amount,
            window_seconds,
        },
    );
}

/// `WalletVelocityLimitCleared` — canonical builder for ceiling removal.
pub fn wallet_velocity_limit_cleared(env: &Env, wallet_id: u64, asset: &Address) {
    publish(
        env,
        ContractEvent::WalletVelocityLimitCleared {
            wallet_id,
            asset: asset.clone(),
        },
    );
}

/// `WalletVelocityLimitExceeded` — canonical builder when a transfer breaches
/// the rolling spending velocity guardrail (Issue #588).
pub fn wallet_velocity_limit_exceeded(
    env: &Env,
    wallet_id: u64,
    asset: &Address,
    attempted_amount: i128,
    current_spent: i128,
    max_amount: i128,
    window_seconds: u64,
) {
    publish(
        env,
        ContractEvent::WalletVelocityLimitExceeded {
            wallet_id,
            asset: asset.clone(),
            attempted_amount,
            current_spent,
            max_amount,
            window_seconds,
        },
    );
}

/// `PolicyExpired` — canonical builder when a time-bounded policy expires
/// (`checked_at >= expired_at`, Issue #587).
pub fn policy_expired(env: &Env, policy_id: &String, expired_at: u64, checked_at: u64) {
    publish(
        env,
        ContractEvent::PolicyExpired {
            policy_id: policy_id.clone(),
            expired_at,
            checked_at,
        },
    );
}

/// `WalletRateLimitSet` — canonical builder for rate-limit configuration.
pub fn wallet_rate_limit_set(
    env: &Env,
    wallet_id: u64,
    max_volume: i128,
    max_count: u32,
    window_seconds: u64,
) {
    publish(
        env,
        ContractEvent::WalletRateLimitSet {
            wallet_id,
            max_volume,
            max_count,
            window_seconds,
        },
    );
}

/// `WalletRateLimitCleared` — canonical builder for rate-limit removal.
pub fn wallet_rate_limit_cleared(env: &Env, wallet_id: u64) {
    publish(env, ContractEvent::WalletRateLimitCleared { wallet_id });
}

/// `("wallet", "org")` — the registry-org binding of a wallet.
///
/// Kept on its historical tuple topic (rather than a canonical variant) so a
/// dashboard filtering on `topic[0] == "wallet"` keeps working; the topic is
/// spelled through [`WALLET_ORG_SET`] instead of an inline literal.
pub fn wallet_org_set(env: &Env, org: &String) {
    emit(env, topic::WALLET, WALLET_ORG_SET, org.clone());
}

// -- Budget ----------------------------------------------------------------

/// One builder for every budget state/configuration change.
///
/// Emits the documented `("budget", action)` tuple event with `detail` and the
/// canonical `BudgetUpdated` event with `(budget_id, action, amount)` — the
/// same two events call sites published by hand, now in one fixed field order.
/// `detail` stays a compact tuple so no event grows on the wire.
pub fn budget_updated<D>(env: &Env, budget_id: &String, action: Symbol, amount: i128, detail: D)
where
    D: IntoVal<Env, Val>,
{
    emit(env, topic::BUDGET, action.clone(), detail);
    publish(
        env,
        ContractEvent::BudgetUpdated {
            budget_id: budget_id.clone(),
            action,
            amount,
        },
    );
}

/// Canonical `BudgetLimitAdjusted` builder for budget limit changes.
///
/// Emits a structured event whenever a budget's spending limit is modified
/// (via `set_limit` or `fund`), capturing the old limit, new limit, and
/// authorizer for external monitoring services and analytics listeners.
pub fn budget_limit_adjusted(
    env: &Env,
    budget_id: &String,
    old_limit: i128,
    new_limit: i128,
    authorizer: &Address,
) {
    publish(
        env,
        ContractEvent::BudgetLimitAdjusted {
            budget_id: budget_id.clone(),
            old_limit,
            new_limit,
            authorizer: authorizer.clone(),
        },
    );
}

/// Canonical `BudgetRollover` builder for period-boundary accounting.
pub fn budget_rollover(
    env: &Env,
    budget_id: &String,
    periods_elapsed: u64,
    carry_over: i128,
    new_window_start: u64,
) {
    publish(
        env,
        ContractEvent::BudgetRollover {
            budget_id: budget_id.clone(),
            periods_elapsed,
            carry_over,
            new_window_start,
        },
    );
}

/// `("budget", "consumed")` — a successful spend and its remaining headroom.
pub fn budget_consumed(env: &Env, budget_id: &String, amount: i128, remaining: i128) {
    emit(
        env,
        topic::BUDGET,
        symbol_short!("consumed"),
        (budget_id.clone(), amount, remaining),
    );
}

/// `("budget", "expired")` — a budget rejected at its expiry deadline.
pub fn budget_expired(env: &Env, budget_id: &String) {
    emit(
        env,
        topic::BUDGET,
        symbol_short!("expired"),
        budget_id.clone(),
    );
}

/// `("budget", "replenish")` — the canonical "fresh allowance is spendable"
/// event used by explicit top-ups and by window rollovers alike.
///
/// [`budget_replenished`] is retained as a compatibility alias; new call sites
/// use this name so the refill action has one spelling across the contract.
pub fn budget_refilled(env: &Env, budget_id: &String, token: Option<Address>, available: i128) {
    emit(
        env,
        topic::BUDGET,
        BUDGET_REPLENISHED,
        (budget_id.clone(), token, available),
    );
}

/// Per-asset window reset, the one budget event whose legacy tuple action
/// (`ast_reset`) and canonical action (`asset_reset`) intentionally differ.
pub fn asset_budget_reset(env: &Env, budget_id: &String, token: &Address, limit: i128) {
    emit(
        env,
        topic::BUDGET,
        symbol_short!("ast_reset"),
        (budget_id.clone(), token.clone(), limit),
    );
    publish(
        env,
        ContractEvent::BudgetUpdated {
            budget_id: budget_id.clone(),
            action: Symbol::new(env, "asset_reset"),
            amount: limit,
        },
    );
}

// -- Proposal --------------------------------------------------------------

/// `("proposal", "approved")` — canonical builder for casting a vote.
///
/// Every accepted approval publishes this event; the topic and payload are
/// unchanged from [`proposal_approved`], which now delegates here.
pub fn proposal_cast(env: &Env, proposal_id: u64, voter: &Address, weight: u32) {
    emit(
        env,
        topic::PROPOSAL,
        PROPOSAL_APPROVED,
        (proposal_id, voter.clone(), weight),
    );
}

/// `("proposal", "rejected")` — a vote that refused the proposal.
pub fn proposal_rejected(env: &Env, proposal_id: u64, rejecter: &Address) {
    emit(
        env,
        topic::PROPOSAL,
        symbol_short!("rejected"),
        (proposal_id, rejecter.clone()),
    );
}

/// `("proposal", "cancelled")` — a cancelled proposal.
pub fn proposal_cancelled(env: &Env, proposal_id: u64) {
    emit(
        env,
        topic::PROPOSAL,
        symbol_short!("cancelled"),
        proposal_id,
    );
}

/// `("proposal", "failed")` — a proposal whose execution failed.
pub fn proposal_failed(env: &Env, proposal_id: u64) {
    emit(env, topic::PROPOSAL, symbol_short!("failed"), proposal_id);
}

/// `("proposal", "closed")` — a closed proposal.
pub fn proposal_closed(env: &Env, proposal_id: u64) {
    emit(env, topic::PROPOSAL, symbol_short!("closed"), proposal_id);
}

/// `("proposal", "defeated")` — a proposal that could no longer pass.
pub fn proposal_defeated(env: &Env, proposal_id: u64, approvals: u32, required: u32) {
    emit(
        env,
        topic::PROPOSAL,
        symbol_short!("defeated"),
        (proposal_id, approvals, required),
    );
}

/// `("proposal", "expired")` — a proposal settled by its deadline.
pub fn proposal_expired(env: &Env, proposal_id: u64) {
    emit(env, topic::PROPOSAL, symbol_short!("expired"), proposal_id);
}

/// `("proposal", "weightok")` — the vote that crossed the approval threshold.
pub fn proposal_weight_threshold_crossed(
    env: &Env,
    proposal_id: u64,
    voter: &Address,
    weight: u32,
) {
    emit(
        env,
        topic::PROPOSAL,
        symbol_short!("weightok"),
        (proposal_id, voter.clone(), weight),
    );
}

/// `("proposal", "dep_fail")` — an unmet proposal dependency.
pub fn proposal_dependency_failed(env: &Env, proposal_id: u64, dependency: u64) {
    emit(
        env,
        topic::PROPOSAL,
        symbol_short!("dep_fail"),
        (proposal_id, dependency),
    );
}

/// `("proposal", "dep_ok")` — a proposal whose dependencies are all met.
pub fn proposal_dependency_satisfied(env: &Env, proposal_id: u64, dependencies: Vec<u64>) {
    emit(
        env,
        topic::PROPOSAL,
        symbol_short!("dep_ok"),
        (proposal_id, dependencies),
    );
}

/// `("proposal", "pruned")` — a pruned proposal record.
pub fn proposal_pruned(env: &Env, proposal_id: u64) {
    emit(env, topic::PROPOSAL, symbol_short!("pruned"), proposal_id);
}

/// `("proposal", "cleaned")` — a cleaned-up proposal record.
pub fn proposal_cleaned(env: &Env, proposal_id: u64) {
    emit(env, topic::PROPOSAL, symbol_short!("cleaned"), proposal_id);
}

/// `("proposal", "pruned_b")` — batched prune summary.
pub fn proposal_pruned_batch(env: &Env, count: u32) {
    emit(env, topic::PROPOSAL, symbol_short!("pruned_b"), count);
}

/// `("proposal", "pruned_r")` — range prune summary.
pub fn proposal_pruned_range(env: &Env, count: u32) {
    emit(env, topic::PROPOSAL, symbol_short!("pruned_r"), count);
}

/// Topic action symbol of [`budget_spend_authorized`] (Issue #608).
pub const BUDGET_SPEND_AUTHORIZED: Symbol = symbol_short!("spendok");

/// Typed payload of [`budget_spend_authorized`] (Issue #608).
///
/// Published once an AI agent's spend has passed every governance check
/// (policy gate, velocity/rate limits, and the budget's own allowance) and the
/// wallet or budget contract is about to initiate it. The payload is kept
/// compact and holds only identifiers and amounts — never signatures, policy
/// internals or other sensitive configuration — so it stays cheap to emit and
/// safe to index.
///
/// * `budget_id` — the budget the spend was authorized against (also carried
///   as the third topic, so a subscriber can filter one budget without
///   decoding the payload);
/// * `agent` — the account the authorization was granted to;
/// * `asset` — the asset being spent;
/// * `amount` — the authorized spend amount;
/// * `remaining` — the budget's headroom for `asset` immediately afterwards;
/// * `authorized_at` — the ledger timestamp the authorization was recorded at.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BudgetSpendAuthorized {
    pub budget_id: String,
    pub agent: Address,
    pub asset: Address,
    pub amount: i128,
    pub remaining: i128,
    pub authorized_at: u64,
}

/// `BudgetSpendAuthorized` — topic `("budget", "spendok", budget_id)` (Issue #608).
///
/// Published on the passing path only: a spend that fails governance never
/// reaches this call, and a failing invocation's events are discarded by the
/// host regardless, so this event is the durable record that an agent's spend
/// cleared every budget-authorization gate.
pub fn budget_spend_authorized(
    env: &Env,
    budget_id: &String,
    agent: &Address,
    asset: &Address,
    amount: i128,
    remaining: i128,
) {
    emit_for(
        env,
        topic::BUDGET,
        BUDGET_SPEND_AUTHORIZED,
        budget_id.clone(),
        BudgetSpendAuthorized {
            budget_id: budget_id.clone(),
            agent: agent.clone(),
            asset: asset.clone(),
            amount,
            remaining,
            authorized_at: env.ledger().timestamp(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Events};
    use soroban_sdk::{contract, contractimpl, TryFromVal};

    #[contract]
    struct Emitter;

    #[contractimpl]
    impl Emitter {
        pub fn wallet(env: Env, account: Address) {
            wallet_created(&env, 7, &account);
            wallet_policy_modified(&env, Some(&account));
            wallet_policy_modified(&env, None);
        }

        pub fn budget(env: Env) {
            let id = String::from_str(&env, "ops");
            budget_refilled(&env, &id, None, 500);
            budget_updated(&env, &id, symbol_short!("reset"), 0, id.clone());
        }

        pub fn proposal(env: Env, voter: Address) {
            proposal_cast(&env, 3, &voter, 40);
            proposal_weight_threshold_crossed(&env, 3, &voter, 40);
        }

        pub fn budget_spend(env: Env, agent: Address, asset: Address) {
            let id = String::from_str(&env, "ops");
            budget_spend_authorized(&env, &id, &agent, &asset, 150, 850);
        }
    }

    fn count_topic(env: &Env, topic: Symbol) -> usize {
        let want: Val = topic.into_val(env);
        env.events()
            .all()
            .iter()
            .filter(|(_, topics, _)| topics.contains(want))
            .count()
    }

    fn canonical_data(env: &Env, topic: Symbol) -> Val {
        let want: Val = topic.into_val(env);
        env.events()
            .all()
            .iter()
            .find(|(_, topics, _)| topics.len() == 1 && topics.contains(want))
            .map(|(_, _, data)| data)
            .expect("canonical event not found")
    }

    fn tuple_data(env: &Env, category: Symbol, action: Symbol) -> Val {
        let cat: Val = category.into_val(env);
        let act: Val = action.into_val(env);
        env.events()
            .all()
            .iter()
            .find(|(_, topics, _)| {
                topics.len() == 2 && topics.contains(cat) && topics.contains(act)
            })
            .map(|(_, _, data)| data)
            .expect("tuple event not found")
    }

    #[test]
    fn wallet_creation_uses_one_canonical_topic() {
        let env = Env::default();
        let account = Address::generate(&env);
        EmitterClient::new(&env, &env.register_contract(None, Emitter)).wallet(&account);
        let created = Symbol::new(&env, "WalletCreated");
        assert_eq!(count_topic(&env, created.clone()), 1);
        assert_eq!(count_topic(&env, topic::WALLET), 0);
        let got: (u64, Address) =
            TryFromVal::try_from_val(&env, &canonical_data(&env, created)).unwrap();
        assert_eq!(got, (7, account));
    }

    #[test]
    fn policy_modification_has_one_shape_for_both_directions() {
        let env = Env::default();
        let account = Address::generate(&env);
        EmitterClient::new(&env, &env.register_contract(None, Emitter)).wallet(&account);
        let wired = canonical_data(&env, Symbol::new(&env, "WalletPolicyConfigured"));
        let got: (Address,) = TryFromVal::try_from_val(&env, &wired).unwrap();
        assert_eq!(got, (account,));
        assert_eq!(
            count_topic(&env, Symbol::new(&env, "WalletPolicyCleared")),
            1
        );
    }

    #[test]
    fn budget_refill_and_update_keep_their_topic_payloads() {
        let env = Env::default();
        EmitterClient::new(&env, &env.register_contract(None, Emitter)).budget();
        let data = tuple_data(&env, topic::BUDGET, BUDGET_REPLENISHED);
        let got: (String, Option<Address>, i128) = TryFromVal::try_from_val(&env, &data).unwrap();
        assert_eq!(got, (String::from_str(&env, "ops"), None, 500));

        assert_eq!(count_topic(&env, Symbol::new(&env, "BudgetUpdated")), 1);
        let canonical = canonical_data(&env, Symbol::new(&env, "BudgetUpdated"));
        let got: (String, Symbol, i128) = TryFromVal::try_from_val(&env, &canonical).unwrap();
        assert_eq!(
            got,
            (String::from_str(&env, "ops"), symbol_short!("reset"), 0)
        );
    }

    #[test]
    fn proposal_cast_and_vote_threshold_keep_distinct_topics() {
        let env = Env::default();
        let voter = Address::generate(&env);
        EmitterClient::new(&env, &env.register_contract(None, Emitter)).proposal(&voter);
        let data = tuple_data(&env, topic::PROPOSAL, PROPOSAL_APPROVED);
        let got: (u64, Address, u32) = TryFromVal::try_from_val(&env, &data).unwrap();
        assert_eq!(got, (3, voter, 40));
        assert_eq!(count_topic(&env, symbol_short!("weightok")), 1);
    }

    #[test]
    fn budget_spend_authorized_emits_standard_topic_and_payload() {
        let env = Env::default();
        let agent = Address::generate(&env);
        let asset = Address::generate(&env);
        EmitterClient::new(&env, &env.register_contract(None, Emitter))
            .budget_spend(&agent, &asset);

        let cat: Val = topic::BUDGET.into_val(&env);
        let act: Val = BUDGET_SPEND_AUTHORIZED.into_val(&env);
        let data = env
            .events()
            .all()
            .iter()
            .find(|(_, topics, _)| {
                topics.len() == 3 && topics.contains(cat) && topics.contains(act)
            })
            .map(|(_, _, data)| data)
            .expect("budget spend authorized event not found");
        let got: BudgetSpendAuthorized = TryFromVal::try_from_val(&env, &data).unwrap();
        assert_eq!(got.budget_id, String::from_str(&env, "ops"));
        assert_eq!(got.agent, agent);
        assert_eq!(got.asset, asset);
        assert_eq!(got.amount, 150);
        assert_eq!(got.remaining, 850);
        assert_eq!(got.authorized_at, env.ledger().timestamp());

        // Exactly one BudgetSpendAuthorized event, filed under the budget
        // domain's standard action symbol, not a bespoke topic.
        assert_eq!(count_topic(&env, BUDGET_SPEND_AUTHORIZED), 1);
    }
}
