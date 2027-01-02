# RCPU Core v2.5.6 - PQ seed recovery fixes

v2.5.6 is a wallet-only fix release for the deterministic PQ recovery seed.
There is no consensus or activation-height change; mainnet PQ CT v5 remains at
100000.

- Fixes the ML-KEM 64-byte deterministic input and removes the stack over-read.
  Existing PQCT addresses are unchanged.
- Fixes seed recovery so new receive addresses and automatic change continue to
  work after `importpqseed`.
- New wallets create a recovery seed at creation; existing wallets create one
  when loaded or unlocked, so the next wallet.dat backup includes it.
- `dumppqseed` returns `{seed, legacy_keys, backup_required, warning}`.
- `importpqseed` rejects all-zero seeds.

Wallet backup guidance: new wallets need the seed for future PQ addresses.
Wallets with legacy PQ keys created before the seed still need one fresh
`wallet.dat` backup in addition to the seed. `getpqinfo.seed_legacy_keys`
reports that condition.
