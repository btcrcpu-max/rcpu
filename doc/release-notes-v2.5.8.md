# RCPU Core v2.5.8

Wallet recovery reliability release. There is **no consensus change**, no
activation-height change, no transaction-format change, no address-format change
and no proof format change. Mainnet PQ CT v5 remains scheduled at **100000**.

## Critical fixes

- **Pruned/assumeutxo wallet loading:** seed-expansion no longer sets
  `rescan_required` before `AttachChain`. The wallet attaches and loads first;
  the PQ recovery rescan runs afterward from the wallet birth time. If the node
  lacks the required blocks, the rescan remains pending and the wallet stays
  loaded instead of failing with `Prune: ...` or `Failed to rescan the wallet
  during initialization`.
- **Expansion scope:** only wallets that have both a seed record and existing
  PQ keys are expanded. A pure ECDSA wallet is not given a PQ seed or a 19 MB
  PQ key set just because it was opened with a PQ-capable binary.
- **Retryable rescan state:** the pending recovery rescan is persisted in a
  `walletpqrescan` record. It is cleared only after a successful scan. A
  failure, abort, pruned gap or assumeutxo gap leaves it set for a later retry.
  `getpqinfo` exposes `pq_rescan_pending`.
- **Import reporting:** `importpqseed` now returns an error when its recovery
  rescan cannot complete, while preserving the pending state for retry.

## Other fixes

- Rescans use the wallet birth time instead of scanning from height zero.
- Qt interactive unlock schedules the PQ recovery rescan after releasing the
  wallet lock so the GUI does not perform the long scan on the UI thread.
- `EncryptWallet`, `createwallet` encryption setup, passphrase changes and
  legacy-wallet migration no longer trigger PQ key expansion or a pending
  rescan.
- `getpqinfo.used` help now matches its real meaning: an output for the address
  appears in wallet transactions. `getpqinfo.addresses` is documented as the
  allocated/used set rather than every pre-derived key.
- The `dumppqseed` object result and the `getpqinfo.used` semantics are
  behavior changes relative to v2.5.5/v2.5.6 scripts; callers must not treat the
  seed result as a bare string or assume `used` is always true.

## Compatibility and migration notes

- Opening a wallet that writes a PQ seed raises its minimum version to
  `FEATURE_PQ_SEED`. That upgrade is one-way; do not reopen the wallet with an
  older v2.5.5 or earlier binary.
- Wallets with legacy PQ keys created before the seed still need one fresh
  `wallet.dat` backup in addition to the seed. `getpqinfo.seed_legacy_keys` and
  `dumppqseed.legacy_keys` report this.
- On a pruned or assumeutxo node, a recovery rescan may remain pending until the
  wallet is opened on a fully synced non-pruned node. The wallet and keys are
  not lost.

## Known remaining work

- The per-index PQ key storage/write-amplification issue remains: the
  `walletpqextra` record is still a single large value, and pointer-only
  allocation updates can rewrite it. `importpqseed` still derives the full
  1000+1000 index space.
- `importpqseed` seed-only recovery still has no allocation cursor information
  for addresses handed out but not yet seen in a transaction; the backup-restore
  path preserves its cursor.
- Derived keys created during pre-attach expansion still record
  `created_height = 0`.
- An RPC `walletpassphrase` call still waits for the recovery rescan; the Qt
  interactive unlock path schedules it after unlock.

## Tests

- `wallet_pq_backup_restore.py` covers backup restore, cursor preservation,
  automatic visibility of post-backup funds, encrypted unlock, `getpqinfo`
  usage and pending rescan reporting.
- `wallet_tests/pq_rescan_state_persists` covers persistence and retention of
  the pending rescan flag when no chain/rescan is available.
- Existing PQ seed, multi-address, key and backup-spend tests remain covered.

The change is wallet-only and internally reviewed/tested. It is not an external
cryptography audit. The v5 conditional internal risk acceptance is unchanged.
