# Response to the v2.5.5 incremental audit

Date: 2027-01-02
Audit target: `v2.5.5` (`5b09798`)
Fix target: next wallet-only maintenance release

## Verification summary

The audit findings were checked against the tree and the two High findings were
reproduced from the code paths:

- `crypto_kem_keypair_derand` consumes `d || z` (64 bytes), while v2.5.5 passed
  only 32 bytes at the KEM boundary.
- After full seed recovery, `next_external` and `next_internal` were left at the
  hard limits, so subsequent address allocation failed and change fell back.

Both are fixed in this change. The detailed disposition is below.

## Finding disposition

### F-1 (High) ML-KEM 32/64-byte derivation mismatch

Confirmed. Fixed without changing existing PQCT addresses:

- `MLKEM768KeyPairFromSeed` now requires exactly 64 bytes (`d || z`).
- `d` remains bytes `32..63` of the original HMAC material.
- `z` is derived separately with
  `RCPU-PQ-KEY-DERIVE-Z-v1` and the same index/purpose inputs.
- The wrapper rejects short or 32-byte inputs.
- Tests cover deterministic output, implicit-rejection `z` independence, and
  valid-ciphertext decapsulation with different `z` values.

Because `d` is unchanged, the ML-KEM public key and PQCT address are unchanged.
Existing valid PQCT notes remain decryptable; `z` is used for implicit
rejection rather than normal decapsulation.

### F-2 (High) Seed restore exhausts allocation pointers

Confirmed. Fixed:

- seed recovery resets the allocation pointers to the start of each range;
- `GenerateNextPQKey` skips transaction-used indexes and allocates remaining
  derived keys instead of failing because a key record already exists;
- wallet reload trusts the persisted allocation cursor rather than forcing it
  to `max_index + 1`;
- v2.5.5 wallets whose cursor is at the old hard limit are normalized on load;
- `importpqseed` continues to derive the full current index space, so historic
  addresses are available to a rescan;
- receive and change allocation work after seed recovery, including reload.

Regression coverage includes a new address and change after import and a
database reload of the allocation cursor.

### F-3 (Medium) Full-index derivation cost

Confirmed and still a tradeoff. A seed-only recovery must reconstruct the
current 2000-index space so an ordinary rescan can find any historic address.
The initial import is batched into one persistence write, but the per-record
`walletpqextra` representation still has large-value write amplification after
recovery. This is not a funds-safety defect; per-index storage is a follow-up
wallet-format optimization rather than part of this security fix.

### F-4 (Medium) Seed export misleading for legacy wallets

Confirmed. Fixed at the interface and lifecycle level:

- new wallets establish a seed at wallet creation;
- existing wallets establish one when loaded or unlocked;
- a subsequent wallet backup therefore includes a seed before future PQ
  addresses are handed out;
- `dumppqseed` returns an object with `seed`, `legacy_keys`, `backup_required`
  and `warning`, instead of silently returning a bare string;
- `getpqinfo` continues to expose `has_seed` and `seed_legacy_keys`.

Legacy keys generated before a seed are still not derivable from that seed;
that is cryptographically impossible. Such a wallet needs one wallet.dat backup
in addition to the seed. The interface now says so explicitly.

### F-5 (Low) Plaintext copies not cleared

Partially fixed:

- the stored seed field uses the secure allocator;
- derived material, ML-DSA seed, KEM `z` and note secret temporary buffers are
  cleansed on every return path;
- RPC import/export temporary vectors are cleansed.

The returned JSON seed string necessarily exists as RPC output and is not
promised to be memory-scrubbed.

### F-6 (Low) Seed-record validation and decryption atomicity

Partially fixed:

- encrypted seed records require the exact 48-byte AES-CBC ciphertext length;
- the seed is decrypted before PQ keys during unlock, so a seed failure cannot
  leave PQ keys decrypted;
- the seed version marker is recorded before the seed record in the same batch.

Full all-or-nothing behavior for failures while decrypting later key records is
still a separate cleanup follow-up.

### F-7 (Low) Seed can be all zero

Fixed. `importpqseed` rejects an all-zero 32-byte seed before writing it.

### F-8 (Info) Tests encoded the defects

Fixed. The functional test no longer expects `next_external == 1000`; it now
checks allocation after recovery. The KEM wrapper test uses the real 64-byte
contract and includes a separate `z` test.

## Consensus and release scope

No consensus rule, transaction format, proof format, or activation height is
changed. This remains a wallet-only release. The mainnet v5 activation height
stays at 100000 and the ECDSA sunset stays at 145120.
