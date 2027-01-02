# RCPU Core v2.5.6

Wallet recovery fix release. There is **no consensus change**, no activation-height
change, no transaction-format change, no address-format change and no proof
format change. Mainnet PQ CT v5 remains scheduled at **100000**.

## Fixes

- ML-KEM-768 deterministic key generation now passes the required 64-byte
  `d || z` input instead of a 32-byte slice. `d` is unchanged, so existing PQCT
  addresses remain valid; the implicit-rejection secret `z` is now derived with
  a separate domain tag. This removes the stack over-read and makes the full
  note secret deterministic.
- Seed recovery now leaves the allocation cursors usable. New receive addresses
  and automatic change reuse unused derived indexes after import; v2.5.5 wallets
  with cursors at the hard limit are normalized on load.
- New wallets create a PQ recovery seed at wallet creation. Existing wallets
  create one when loaded or unlocked, so the next `wallet.dat` backup covers
  future PQ addresses.
- `dumppqseed` now returns an object containing `seed`, `legacy_keys`,
  `backup_required` and a warning. It no longer silently creates a seed as a
  side effect of export.
- `importpqseed` rejects an all-zero seed and may replace a creation-time seed
  in an empty wallet; a wallet that already has PQ keys refuses a different seed.
- Seed records use the secure allocator and require an exact 48-byte encrypted
  seed payload. Temporary derivation material is cleansed on return.

## Legacy keys and migration

Keys created before the seed was established are still not derivable from the
seed. A wallet that held legacy PQ keys needs one fresh `wallet.dat` backup after
the seed is created. `getpqinfo.seed_legacy_keys` and
`dumppqseed.legacy_keys` report this condition.

New wallets do not have this limitation: the seed exists before any PQ address
is created, and a seed backup is sufficient for future receive and change keys.
The first wallet backup made after wallet creation includes that seed.

## Recovery steps

1. Upgrade to v2.5.6 and unlock the wallet.
2. Run `dumppqseed` and store the `seed` offline.
3. For a wallet with legacy keys, also run `backupwallet` and keep the new
   `wallet.dat` backup.
4. To recover, create a current wallet, run `importpqseed "<64-hex-seed>"`, and
   run `rescanblockchain`.
5. Verify addresses and balances, then create a fresh backup.

Where old backups are used, run `importpqseed` with the same seed and rescan so
that derived addresses created after the backup are restored.

## Known limitation

A seed-only recovery still derives the complete current 1000 external and 1000
internal PQ index space. The `walletpqextra` record therefore remains large;
per-index storage is a future wallet-format optimization. This is a performance
issue, not a funds-safety issue.

## Tests

- deterministic ML-DSA-65 key generation;
- deterministic ML-KEM-768 `d || z` key generation through the 64-byte contract;
- changing `z` alone preserves the public key and valid ciphertext decapsulation;
- seed restore reproduces receive/change addresses and keeps allocation usable
  across reload;
- legacy keys survive seed creation;
- encrypted seed reload and unlock;
- `wallet_pq_seed.py` covers export object fields, all-zero/different seed
  rejection, and new address/change allocation after import.

The seed and recovery changes are internally reviewed and tested. They are not
an external cryptography audit. The existing v5 conditional internal risk
acceptance remains unchanged.
