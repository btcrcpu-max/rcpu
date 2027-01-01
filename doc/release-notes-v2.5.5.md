# RCPU Core v2.5.5

Wallet recovery release. There is **no consensus change**, no activation-height
change, no transaction-format change, no address-format change and no proof
format change. Mainnet PQ CT v5 remains scheduled at **100000**.

## Deterministic PQ key derivation

The wallet now stores a 32-byte PQ recovery seed. New transparent PQ addresses,
PQCT addresses and automatic change keys are derived deterministically from it:

```text
material = HMAC-SHA512(recovery_seed,
                       "RCPU-PQ-KEY-DERIVE-v1" || index_le32 || purpose)
```

- first 32 bytes derive the ML-DSA-65 key pair;
- next 32 bytes derive the ML-KEM-768 note key pair.

A seed backup therefore covers future PQ addresses without requiring a new
`wallet.dat` backup after every address or automatic change.

The seed is stored in a separate `walletpqseed` wallet-database record, encrypted
with the wallet master key when the wallet is encrypted, and cleared from memory
when the wallet is locked. Writing a seed raises the wallet minimum version to
`FEATURE_PQ_SEED`; older binaries must not reopen that wallet and continue
generating non-derived keys.

## New RPCs and status fields

- `dumppqseed` returns the recovery seed as 64 hex characters. An encrypted
  wallet must be unlocked first.
- `importpqseed "<64-hex-seed>"` imports the seed and derives all missing PQ
  indexes. Run `rescanblockchain` afterward to find historical outputs.
- `getpqinfo` now reports `has_seed` and `seed_legacy_keys`.

This is not a BIP32 or BIP39 implementation. The recovery material is a raw
32-byte seed encoded as hex, not a mnemonic phrase.

## Legacy keys and migration

Keys created before the seed was established remain ordinary independently
generated ML-DSA-65 and ML-KEM-768 keys. They are preserved and are not changed
by this release.

The seed cannot derive those legacy keys. A wallet that already holds legacy PQ
funds needs:

1. one fresh `wallet.dat` backup after the seed is created;
2. preserve that backup together with the recovery seed.

`getpqinfo.seed_legacy_keys` reports whether legacy keys predated the seed. New
wallets have `seed_legacy_keys=false`.

When restoring a wallet backup made before later addresses were created, run
`importpqseed` with the same seed and rescan to derive the missing addresses.

## Tests

- deterministic ML-DSA-65 and ML-KEM-768 key generation;
- seed restore reproduces receive and automatic change addresses;
- legacy keys survive seed creation unchanged;
- encrypted seed survives wallet reload and unlock;
- `wallet_pq_seed.py` functional recovery test.

The deterministic PQ seed implementation is internally reviewed and tested. It
is not an external cryptography audit. The existing v5 conditional internal risk
acceptance remains unchanged.
