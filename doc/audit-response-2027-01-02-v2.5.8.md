# Response to the v2.5.7 second audit

Date: 2027-01-02
Audit target: `v2.5.7` (`f5fbaae`)
Fix target: `v2.5.8`

## Verified findings

- **N-1 (High) confirmed.** `rescan_required = true` was set whenever seed-key
  expansion derived keys. `AttachChain` then used height zero before its pruned
  / assumeutxo checks and could fail wallet loading.
- **N-2 (Medium) confirmed.** The expansion gate did not require existing PQ
  keys, so a seeded pure-ECDSA wallet was expanded on a later open.
- **N-3 (Medium) confirmed.** The pending rescan was memory-only, cleared before
  scanning, and `importpqseed` ignored scan failure.
- **N-4 (Medium) confirmed.** The unlock path started at height zero and the
  Qt path ran the scan synchronously.
- **N-5 (Medium) confirmed.** `EncryptWallet`/`createwallet` internally unlocked
  the wallet and triggered PQ expansion. Per-index storage/write amplification
  remains a separate optimization.
- **N-6 (Low) confirmed.** `getpqinfo.used` help did not match the new meaning.
- **N-7 (Info) confirmed.** Legacy-wallet migration could leave a pending flag,
  and pre-attach expanded keys still recorded `created_height = 0`.
- **R-2, R-3, R-4, R-5, R-6 and F-3** were checked; their remaining status is
  listed below.

## Fixes in v2.5.8

### N-1: pruned/assumeutxo-safe loading

Seed expansion no longer sets `rescan_required`. Keys are still derived before
chain attachment, but the recovery rescan is scheduled after `AttachChain`
using `RescanPQSeedKeysIfNeeded()` from the wallet birth time. A failed,
pruned, assumeutxo or aborted scan does not fail wallet loading; it leaves the
pending flag set and emits a warning.

### N-2: PQ-only expansion

Existing wallets are given/read a seed and expanded only when they already have
PQ keys or a seed record. Pure ECDSA wallets are left without a seed or PQ key
set. The per-wallet test covers this by unloading and reloading a wallet with
no PQ keys.

### N-3: persisted and retryable rescan state

A `walletpqrescan` wallet record stores the pending state. It is set when keys
are expanded or seeded via import, and cleared only after a successful scan.
Failed scans retain it for later retry. `getpqinfo.pq_rescan_pending` exposes
the state. `importpqseed` reports an error when its rescan cannot complete.

### N-4: birth-time and asynchronous interactive rescan

The explicit rescan uses the wallet birth time instead of height zero, and
checks the `ScanForWalletTransactions` result. The Qt `interfaces::unlock`
path schedules the rescan after unlocking so it does not run on the UI thread.
RPC `walletpassphrase` remains synchronous.

### N-5: no derivation during encryption

`EncryptWallet`, createwallet encryption setup, passphrase changes and
legacy-wallet migration use the non-expanding unlock path. No 1999-key
expansion is triggered merely by encrypting a wallet.

### N-6 / N-7

- `getpqinfo.used` and `addresses` help now describe allocated/used behavior.
- Migration no longer triggers an expansion/pending scan.
- Pre-attach expanded keys still have `created_height = 0` (informational).

## Remaining findings

- **R-2:** new wallets still establish a seed; writing it remains a one-way
  `FEATURE_PQ_SEED` upgrade. Existing pure-ECDSA wallets no longer acquire a
  seed. This is documented in the release notes/README.
- **R-3:** seed-only `importpqseed` has no allocation-cursor information for
  issued-but-unpaid addresses and still resets allocation to the start of the
  ranges.
- **R-4:** `LoadPQExtraSet` still has no `max(index)+1` fallback.
- **R-5:** the `dumppqseed` object result and `getpqinfo.used` behavior change
  are breaking relative to v2.5.5/v2.5.6 scripts; release notes call this out.
- **R-6 / F-3:** the single large `walletpqextra` key set, full 2000-key
  derivation and pointer-only rewrite amplification remain for a future
  per-index storage change.
