# RCPU Core v2.5.7

Wallet recovery-visibility fix. There is **no consensus change**, no activation
height change, no transaction-format change, no address-format change and no
proof format change. Mainnet PQ CT v5 remains scheduled at **100000**.

## The problem this fixes

Restoring an older `wallet.dat` could leave funds on PQ addresses created after
that backup invisible. The seed was present in the backup, but the missing
addresses were not derived, and the wallet did not rescan for them. Users could
reasonably conclude their coins had been lost even though the keys were
recoverable.

## Fixes

- Opening a wallet that already contains a seed record now derives every missing
  seed-backed PQ key before chain attachment. When that expansion adds keys, the
  wallet automatically rescans from its birth height, so post-backup PQ balances
  become visible.
- Encrypted wallets perform the same key expansion on their first successful
  unlock. `walletpassphrase` and the Qt wallet unlock path run the pending rescan
  after the wallet lock is released.
- The recovery scan preserves the live external/internal allocation cursors.
  Existing receive and change allocation behavior is unchanged.
- `importpqseed` now rescans the chain by default. It accepts an optional
  `rescan=false` argument for callers that will rescan separately.
- `getpqinfo` now lists only allocated or used PQ indexes and reports real
  `used` flags, instead of listing every pre-derived key and always reporting
  `used=true`.
- The wallet no longer has to rely on the user to run `importpqseed` and
  `rescanblockchain` when the backup itself contains the seed.

## Legacy keys

Keys created before the seed was established are still not derivable from it.
A wallet that held legacy PQ keys still needs one fresh `wallet.dat` backup
after the seed is created. `getpqinfo.seed_legacy_keys` and
`dumppqseed.legacy_keys` report this condition.

## Recovery behavior

- Restore the wallet backup and open it: missing seed-derived PQ addresses are
  expanded and the wallet rescans automatically when new keys are added.
- If only the seed is available, create a current wallet and run
  `importpqseed "<64-hex-seed>"`; it derives the index space and rescans.
- Encrypted wallets complete the expansion/rescan when unlocked.
- The existing legacy-key warning remains unchanged.

## Tests

- `wallet_pq_backup_restore.py` covers a backup made before a new receive
  address, a post-backup transfer, automatic expansion, cursor preservation,
  automatic rescan/balance visibility, and the encrypted unlock path.
- Existing PQ seed, multi-address, key, and backup-spend tests continue to pass.

The change is wallet-only and internally reviewed/tested. It is not an external
cryptography audit. The v5 conditional internal risk acceptance is unchanged.
