# RCPU Core v2.5.9

Wallet recovery-window fix. There is **no consensus change**, no activation-height
change, no transaction-format change, no address-format change and no proof
format change. Mainnet PQ CT v5 remains scheduled at **100000**.

## Fixes

- **N-8 early-backup window:** a backup made before the first PQ key contains
  the seed but no PQ key record. Restoring it now derives the small window
  external 0..19 and internal 1000..1019 before the normal chain-attachment
  rescan, instead of silently leaving the first post-backup PQ funds invisible.
  An encrypted wallet sets the persisted pending rescan on unlock because its
  load-time scan ran while locked. The small window is about 40 keys rather than
  2000. A seeded wallet with no observed PQ usage keeps only this window across
  later opens; when PQ usage (or a non-default allocation cursor) is present,
  the full index space is expanded as before.
- **N-10 pending-allocation guard:** while a recovery rescan is pending, new PQ
  receive/change allocation is refused. A received-but-not-yet-scanned index
  can no longer be handed out as a "new" address. RPC callers receive a pending
  recovery rescan error instead of a misleading unlock error.
- **N-9/N-11 guardrails:** the locked deferral path logs that a pending scan was
  deferred; the Qt unlock hook and wallet-load warning avoid accessing a null
  chain.
- **N-12:** pruned/assumeutxo pending rescans are still retried on later loads;
  repeated log warnings are expected after an unsuccessful attempt.

## Compatibility and remaining work

- The one-way `FEATURE_PQ_SEED` upgrade, legacy-key backup requirement and
  `dumppqseed` object result are unchanged from v2.5.8.
- The per-index key storage/write-amplification issue (R-6/F-3), seed-only
  allocation cursor semantics (R-3), `LoadPQExtraSet` fallback (R-4) and
  pre-attach `created_height = 0` (N-7 Info) remain for later work.
- A 20-address recovery window cannot discover addresses created far beyond the
  first window after a seed-only backup; those require `importpqseed`, which
  derives the full index space.

## Tests

- `wallet_pq_backup_restore.py` now covers a backup taken before the first PQ
  address, restores it, and verifies the first received balance and address.
- `wallet_tests/pq_rescan_state_persists` now also verifies that new PQ
  allocation is refused while a recovery rescan is pending.
- Existing PQ seed, multi-address, encrypted backup, and PQCT v5 tests remain
  covered.

The change is wallet-only and internally reviewed/tested. It is not an external
cryptography audit. The v5 conditional internal risk acceptance is unchanged.
