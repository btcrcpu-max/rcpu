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
- bytes `32..63` are the ML-KEM-768 `d` value and seed the note public key.

The ML-DSA-65 key generation uses the same seed-expansion construction as the
vendored ML-DSA implementation, but receives the seed explicitly instead of
reading fresh randomness. ML-KEM-768 uses the reference implementation's
`crypto_kem_keypair_derand` entry point with 64 bytes (`d || z`). The `d` value
is kept at bytes `32..63` of the original material so existing PQCT addresses
remain unchanged; `z`, the implicit-rejection secret, is derived separately with
the domain label `RCPU-PQ-KEY-DERIVE-Z-v1`.

The current address space remains:

- index 0: legacy index-0 key;
- indexes `1..999`: external receive keys;
- indexes `1000..1999`: internal change keys.

## Wallet storage

The seed is stored as a separate `walletpqseed` wallet-database record, not in
the PQ key record. New wallets create it at wallet creation. Existing wallets
create/read it only when they already have PQ keys or a seed record; a pure
ECDSA wallet is not given a seed or pre-expanded PQ keys. When a wallet that
contains both a seed record and PQ keys is opened, missing seed-backed PQ keys
are derived before chain attachment; allocation cursors are preserved. A
backup made before the first PQ key (seed record but no PQ keys) derives the
small recovery window external 0..19 and internal 1000..1019. A seeded wallet
with no observed PQ usage keeps only that window; PQ usage or a non-default
allocation cursor triggers the full index-space expansion. The recovery
rescan is scheduled after chain attachment and uses the wallet birth time. A
failed/pruned/assumeutxo rescan does not fail wallet loading: the pending state
is persisted in `walletpqrescan`, exposed as
`getpqinfo.pq_rescan_pending`, and retried later. New PQ address allocation is
refused while that recovery rescan is pending. The same expansion and pending
rescan run after the first successful unlock of an encrypted wallet.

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

Returns an object containing the 32-byte recovery seed as 64 hex characters,
`legacy_keys`, `backup_required` and a `warning`. For an encrypted wallet, the
wallet must be unlocked. Anyone who obtains the seed can spend PQ funds derived
from it.

```text
importpqseed "<64-hex-seed>"
```

Imports a seed into a wallet and derives all missing PQ keys across the current
index space. A fresh wallet with no PQ keys may replace its creation-time seed;
once PQ keys exist, a different seed is refused. Import resets the allocation
pointers and skips transaction-used indexes, so new PQ addresses and change
continue to work after recovery. By default `importpqseed` also rescans the
chain from the wallet birth time; pass `rescan=false` only if a rescan will be
performed separately. If the rescan cannot complete, the RPC reports an error
and the pending state is retained for retry.

## Legacy keys and migration

Keys created before the seed was established are not derivable from the seed.
They remain ordinary independent PQ keys in the wallet. A wallet that already
holds legacy PQ funds therefore needs one fresh `wallet.dat` backup after the
seed is created. That backup contains both the legacy keys and the seed.

For a new wallet, the seed is established at wallet creation, so it alone is
sufficient to reconstruct every PQ key created afterward. For an existing PQ
wallet, the seed is established when the upgraded binary loads or unlocks it;
keys created earlier are reported by `seed_legacy_keys`. Existing pure ECDSA
wallets are left without a seed until they actually use PQ.

This is intentionally not presented as a BIP32 or BIP39 implementation. The
recovery material is a raw 32-byte seed encoded as hex, not a mnemonic phrase.

## Recovery procedure

1. Restore the `wallet.dat` backup, or create a wallet with a current binary.
   Opening an older seed-bearing PQ backup expands missing seed-derived
   addresses and schedules a birth-height rescan after chain attachment. A
   backup made before the first PQ key uses the first 20 external and 20
   internal indexes as its recovery window; use `importpqseed` if addresses
   beyond that window were issued.
2. If the node is pruned or using assumeutxo and cannot scan the required
   blocks, the wallet remains loaded with `pq_rescan_pending=true`; reopen it on
   a fully synced non-pruned node to finish the scan.
3. If only the seed is available, run `importpqseed "<64-hex-seed>"`. It derives
   the full index space and rescans automatically, reporting an error if the
   scan cannot complete.
4. For an encrypted wallet, unlock it; Qt schedules the recovery rescan after
   unlock, while RPC `walletpassphrase` waits for it.
5. Verify the expected addresses and PQ/PQCT balances with `getpqinfo` and
   `getbalances`.
6. Back up the restored wallet database.

## Verification

Unit coverage:

- deterministic ML-DSA-65 key generation from a fixed seed;
- deterministic ML-KEM-768 key generation from a 64-byte `d || z` seed;
- changing only `z` leaves the note public key unchanged and still decapsulates
  valid ciphertexts;
- seed restore produces identical address indexes and preserves allocation
  pointers across a wallet reload;
- legacy independently generated PQ keys survive seed creation unchanged;
- automatic change addresses are reproducible from the seed;
- encrypted seed is cleared on lock and restored on unlock;
- the persisted PQ recovery-rescan flag survives reload and is retained when no
  chain is available to complete the scan;
- new PQ allocation is refused while a recovery rescan is pending.

Functional coverage:

- `wallet_pq_seed.py` exercises `dumppqseed`, `importpqseed`, address
  reproduction, new receive/change allocation after recovery, all-zero seed
  rejection, different-seed rejection and `seed_legacy_keys` reporting;
- `wallet_pq_backup_restore.py` verifies that restoring a backup made before a
  new PQ address automatically expands the key space, preserves allocation
  cursors, rescans and shows the post-backup balance, including for encrypted
  wallets after unlock; it also covers a backup taken before the first PQ key,
  real `used` flags and pending rescan reporting.
