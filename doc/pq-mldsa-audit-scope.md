# PQ migration: ML-DSA audit scope and activation gates

Status: internal audit scope for the PQClean ML-DSA-65 integration. The project
decision is to use internal audit rather than a paid external audit. No
mainnet or testnet activation is approved by this document, and internal review
is not independent third-party assurance.

## 1. Code under review

- `src/pq/mldsa65/`: PQClean ML-DSA-65 clean implementation, pinned at
  upstream commit `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`, plus
  `fips202`, `randombytes`, and `compat`.
- `src/pq/mldsa65/mldsa65.{h,cpp}`: RCPU wrapper (`VerifyMLDSA65`), exact
  sizes and context limit.
- `src/script/interpreter.{h,cpp}`: `SCRIPT_VERIFY_PQ`, `OP_CHECKPQCSIG`,
  67-shard reassembly, `SHA256(pk)` binding, BIP143 `SIGHASH_ALL`, context
  `RCPU-PQ-TX-v1`.
- `src/validation.cpp`: `nPQActivationHeight` flag wiring for blocks and
  mempool.
- `src/consensus/params.h`, `src/kernel/chainparams.cpp`: schedule fields.
  PQ/CT and ECDSA heights are mainnet 40000/145120, testnet 35000/45000, and
  regtest 500/600.
- Tests: `src/test/pq_mldsa_tests.cpp` (KAT, tamper, P2WSH script, 499/500
  gate).

## 2. Required review questions

1. **KAT and negative vectors**
   - NIST ACVP ML-DSA-65 deterministic pure KAT count 0 passes.
   - Additional counts, wrong context, wrong message, truncated/extended
     signature, non-canonical encodings, all-zero/oversized public keys.
2. **Signature semantics**
   - Is `SIGHASH_ALL` over BIP143 the intended binding for the P2WSH
     template? Does it bind all outputs, amounts, nonces, and range proofs
     for the transaction version in use?
   - Is `RCPU-PQ-TX-v1` domain separation sufficient? Is a chain/fork id
     needed for replay protection?
3. **Script/template**
   - 67-shard order and sizes, stack limits, cleanstack, `OP_CHECKPQCSIG`
     only under `SCRIPT_VERIFY_PQ`.
   - `SHA256(pk)` binding; no pubkey substitution.
   - P2WSH direct path; P2SH-P2WSH nested path is currently not allowed.
4. **Implementation**
   - Constant-time behavior for verification (public data); secret handling
     in test-only key generation/signing.
   - Memory safety, integer bounds, error paths, compiler warnings, MSVC and
     MinGW builds.
   - Build reproducibility and no network dependency.
5. **Consensus/rollout**
   - Old-node behavior (`BAD_OPCODE`), first-spend split, replay protection,
     migration wallet, exchange/pool handling.
   - Testnet/mainnet activation must be reviewed by this internal audit; the
     current heights may be moved forward if it is not complete.

## 3. Acceptance gates

- Internal cryptographic review of PQClean ML-DSA-65 and the wrapper. A paid
  external independent review is not required by the project decision.
- NIST KAT + negative vectors in CI.
- Fuzz targets for signature/context/template parsing without crashes.
- Activation remains review-gated; the current schedule is mainnet 40000,
  testnet 35000, regtest 500, with ECDSA at 145120/45000/600.
- Regtest 500/600 tests pass.
- Move the current activation heights forward if the internal audit is not
  complete before release.

## 4. Non-goals

- PQ CT (lattice/STARK commitments) is research, not part of this migration.
- P2SH-P2WSH nested PQ outputs are not enabled in this version.
- Wallet signing/address support is not implemented by the audit scope; a
  separate wallet PR is required before user-facing activation.
