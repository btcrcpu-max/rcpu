# RCPU Core v2.0.8

## Audit follow-up

v2.0.8 addresses the actionable findings from the 2026-12-17 full and
incremental security reviews of v2.0.7.

### Wallet and key safety

- **PQ change:** transparent transactions use the wallet's PQ P2WSH script for
  change by default after PQ activation, and force PQ change at the ECDSA
  sunset. This closes the post-sunset path where P2WPKH change would become
  unspendable. `getrawchangeaddress` also defaults to the PQ change address at
  PQ activation and refuses ECDSA change types at the ECDSA sunset.
- **PQ secret copies:** `PQKeyRecord` secret fields now use the secure
  allocator. `GetPQSecret`/`GetPQCTNoteSecret`, the PQCT spend candidate, and
  the local spend/note keys use secure containers.
- **Unlock rollback:** a failed PQ decryption no longer leaves `vMasterKey`
  populated; the wallet remains locked.
- **RNG failure:** ML-DSA-65 and ML-KEM-768 key generation and signing/
  encapsulation now fail closed if `randombytes()` fails. The vendored
  component READMEs now describe the internal review status and this local
  change.

### Consensus and mempool

- **CT rangeproof cap:** the `max_value <= MAX_MONEY` check is applied from
  `nCTStrictRulesHeight`, preserving historical pre-strict-rule block
  acceptance. Current rules are unchanged.
- **Mempool revalidation:** `nCTStrictRulesHeight`, `nCTActivationHeight`, and
  `nBanPathAHeight` are now included in the block-connection trigger set, so a
  future reschedule cannot leave stale transactions in the mempool.
- **STARK decoder bounds:** hash-table, query, FRI-root, final-layer, and FRI
  query counts are checked against remaining packet bytes before allocation.
  `MAX_FRI_FINAL_LAYER` is now derived from
  `STARK_EXTENSION_FACTOR / STARK_FRI_DEGREE_FACTOR`.
- **FRI regression:** added a test with a valid recomputed terminal root but a
  non-constant terminal layer, plus terminal-layer length 31/33 cases.
- **Proof format reporting:** `getblockchaininfo` now reports
  `pqct_proof_format: "PQCTSTK4"`, and startup logs the same format string.

### Documentation

- Updated CT sunset wording to "at or after" in the announcement, migration
  guide, and reject messages.
- Documented that only the low 32 bits of an external 64-bit Etchash nonce are
  used.
- Corrected the statement that the GPG key is attached to each release; the key
  is committed as `RCPU-DEV-GPG-KEY.asc` in the repository root.
- Documented the PQ CT v4 one-way property: there is no v4-to-transparent
  withdrawal path. Wallet RPC help now warns users explicitly.
- Corrected the v2.0.5 CI-run history in `doc/pqct-build-verification.md`.

## Compatibility and activation

Mainnet 40000, testnet 35000, and regtest 500 activation heights are unchanged.
The `PQCTSTK4` proof format is unchanged from v2.0.7; v2.0.7 nodes are not
required to change proof format, but upgrading to v2.0.8 is recommended before
mainnet activation because of the wallet and key-safety fixes. No wallet
database migration is required. No reindex is expected; the CT rangeproof gate
only restores pre-strict-rule behavior for historical validation.

## Verification

For release assets:

```bash
sha256sum -c SHA256SUMS-linux.txt
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```

The release signing key is the repository-root `RCPU-DEV-GPG-KEY.asc`
(fingerprint `934D 5BC9 5DD4 B3AC FEF5 21B9 5476 3350 1FE4 B8EE`).

## Remaining open items

- Full-audit H-1: proof generation/verification cost, memory, and the
  byte-based P2P proof budget still need target-hardware measurement and an
  economic/DoS decision.
- Full-audit H-2 / incremental H-2: the STARK/FRI terminal-layer defect is
  fixed, but the formal FRI soundness/ZK argument and external cryptography
  review remain open. The accepted target is approximately 64-bit, not 128-bit.
- PQ CT has no v4-to-transparent withdrawal path by design in this version.
- Full-audit M-3 (dual-algorithm re-anchor credit), M-4 (presync continuation
  PoW accounting), L-1 (undocumented raw `OP_CHECKPQCSIG` risk), and L-2
  (Etchash commitment-only / third-party acceptance) remain open for a future
  consensus/sync review.
- Full-audit N-4/N-5 (orphan per-netgroup quotas and deletion-path tests) and
  the single-maintainer governance finding remain open.
