# RCPU PQ deterministic key derivation

## Purpose

Before this change, every new transparent PQ address, PQCT address, and
automatic change address created a new independent ML-DSA-65 and ML-KEM-768 key.
A backup made before that address was created could not recover the new key.
If `wallet.dat` was later lost, funds on addresses created after the last backup
were permanently unspendable.

This change adds a wallet-level 32-byte recovery seed. New PQ keys are derived
deterministically from that seed, so a single seed backup covers future
addresses and automatic change.

This is a wallet-only change. It does not change consensus rules, activation
heights, transaction formats, address formats, or proof formats.

## Derivation

For index `i` and purpose `p` (`0` = receive/external, `1` = change/internal):

```text
material = HMAC-SHA512(key = recovery_seed,
                       data = "RCPU-PQ-KEY-DERIVE-v1" ||
                              uint32_le(i) || uint8(p))
```

- bytes `0..31` seed the ML-DSA-65 key pair;
- bytes `32..63` seed the ML-KEM-768 note key pair.

The ML-DSA-65 key generation uses the same seed-expansion construction as the
vendored ML-DSA implementation, but receives the seed explicitly instead of
reading fresh randomness. ML-KEM-768 uses the reference implementation's
`crypto_kem_keypair_derand` entry point.

The current address space remains:

- index 0: legacy index-0 key;
- indexes `1..999`: external receive keys;
- indexes `1000..1999`: internal change keys.

## Wallet storage

The seed is stored as a separate `walletpqseed` wallet-database record, not in
the PQ key record. A wallet without the new record remains readable by older
binaries through its ordinary PQ key records.

The seed is encrypted with the wallet master key when the wallet is encrypted
and cleared from memory when the wallet is locked. The seed record also stores a
`legacy_keys` flag when PQ keys already existed before the seed was established;
`getpqinfo` exposes this as `seed_legacy_keys`. It is included in
`wallet.dat` backups. Writing a seed raises the wallet minimum version to
`FEATURE_PQ_SEED`; older binaries must not reopen that wallet and continue
generating non-derived keys.

## New RPCs

```text
dumppqseed
```

Returns the 32-byte recovery seed as 64 hex characters. For an encrypted
wallet, the wallet must be unlocked. Anyone who obtains the seed can spend PQ
funds derived from it.

```text
importpqseed "<64-hex-seed>"
```

Imports a seed into a wallet and derives all missing PQ keys across the current
index space. It refuses to replace a different existing seed. This is intended
for recovery; the wallet should be rescanned after restoring keys.

## Legacy keys and migration

Keys created before the seed was established are not derivable from the seed.
They remain ordinary independent PQ keys in the wallet. A wallet that already
holds legacy PQ funds therefore needs one fresh `wallet.dat` backup after the
seed is created. That backup contains both the legacy keys and the seed.

For a new wallet, the seed alone is sufficient to reconstruct every key
created after the seed was established.

This is intentionally not presented as a BIP32 or BIP39 implementation. The
recovery material is a raw 32-byte seed encoded as hex, not a mnemonic phrase.

## Recovery procedure

1. Restore or create a wallet with a current binary.
2. Run `importpqseed "<64-hex-seed>"`.
3. Rescan the chain with `rescanblockchain` if the recovered addresses are not
   yet reflected in the wallet history.
4. Verify the expected addresses and PQ/PQCT balances.
5. Back up the restored wallet database.

## Verification

Unit coverage:

- deterministic ML-DSA-65 key generation from a fixed seed;
- deterministic ML-KEM-768 key generation from a fixed seed;
- seed restore produces identical address indexes;
- legacy independently generated PQ keys survive seed creation unchanged;
- automatic change addresses are reproducible from the seed;
- encrypted seed is cleared on lock and restored on unlock.

Functional coverage:

- `wallet_pq_seed.py` exercises `dumppqseed`, `importpqseed`, address
  reproduction; a different seed is rejected.
