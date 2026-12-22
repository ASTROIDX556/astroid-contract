# Treasury batch transfer validation and error propagation

This branch tracks the treasury contract work for issue #775: batch transfer
validation and precise error propagation for multi-agent funding runs.

## Scope

Soroban contract calls are already atomic within one invocation: a panic or
a returned error rolls back every storage write and token transfer the
invocation made, including ones earlier in the same call. `batch_transfer`
in `contracts/treasury/src/lib.rs` does not need to (and does not try to)
build its own rollback mechanism — what it is responsible for, and what the
audit against this issue confirmed it already does, is *failing fast with a
precise error* before any external token-client call begins, rather than
failing deep into a partially-executed sequence of cross-contract calls:

- Every leg's amount is validated (`require_positive_amount`) and the
  payout total accumulated with checked math (`safe_add`) *before* the
  cumulative balance, time-lock and reentrancy checks run, and well before
  the token client is ever touched.
- The batch is checked against the treasury's recorded holding
  (`Error::InsufficientFunds`) and re-checked inside `settle_batch` right
  before the ledger is debited, because a queued batch can settle long after
  it was requested.
- Size is bounded (`MAX_BATCH_PAYMENTS`); an empty or oversized batch is
  refused with `Error::InvalidInput` before any storage read.
- `settle_batch` locks reentrancy before the first external call, evaluates
  policy per leg, debits the budget and the internal ledger once for the
  aggregate, and only then loops the real token transfers — so a bad leg
  (invalid amount, a policy denial, a token-client failure) is caught by the
  validation pass or the token call itself and the *whole* invocation
  reverts via the host, leaving every recipient unpaid and every balance
  exactly as it was.
- Integration tests in `contracts/treasury/src/test.rs` already exercise
  exactly the "one invalid leg" scenario the issue describes:
  `batch_transfer_rolls_back_when_one_leg_is_invalid` (a zero-amount leg
  between two valid ones reports `Error::InvalidAmount` and asserts no
  recipient was paid and the holding is untouched),
  `batch_transfer_over_balance_pays_nobody`,
  `batch_transfer_rejects_empty_and_oversized_batches` and
  `batch_transfer_at_the_maximum_size_succeeds`.

No functional gap was found and no behavior changed on this branch: the
validate-before-execute ordering and the "atomic rollback" acceptance
criterion are both already satisfied, the first by the contract's own
pre-flight checks and the second by the Soroban host's own invocation
semantics, not by anything this contract had to build. This file records
that verification and makes the distinction explicit, rather than claiming
new atomicity work that would not be honest about what the platform already
provides for free.

## Verification

```bash
cargo test -p astroid-treasury
cargo clippy -p astroid-treasury -- -D warnings
```

Current result in this environment: 122 passed, 0 failed; clippy clean.

Closes #775
