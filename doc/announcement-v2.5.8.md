# RCPU Core v2.5.8 - Recovery reliability fixes

v2.5.8 is a wallet-only reliability fix for the v2.5.7 audit. There is no
consensus or activation-height change; mainnet PQ CT v5 remains at 100000.

- Pruned/assumeutxo wallet loading no longer fails because of a forced
  pre-attach rescan. The wallet loads, the recovery rescan runs after chain
  attachment, and failure leaves a persisted pending state.
- Pure ECDSA wallets are no longer given a PQ seed or expanded PQ key set.
- The pending PQ recovery rescan is persisted and only cleared after a
  successful scan; `getpqinfo.pq_rescan_pending` reports it.
- `importpqseed` reports failure when its rescan cannot complete.
- Rescans use the wallet birth time instead of height zero.
- Encryption, passphrase changes and legacy migration no longer trigger PQ
  key expansion.
- Qt unlock runs the recovery rescan after releasing the wallet lock.

Existing v2.5.6/v2.5.7 seed-bearing wallets with PQ keys still auto-expand and
recover post-backup balances. Legacy-key warnings and the one-way
`FEATURE_PQ_SEED` upgrade remain unchanged.
