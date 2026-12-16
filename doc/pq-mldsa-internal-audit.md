# ML-DSA internal review — RCPU PQ integration

Status: internal review only. This is **not** an independent audit and does not
authorize mainnet or testnet activation.

## Artifacts reviewed

- `src/pq/mldsa65/`: PQClean clean ML-DSA-65, pinned at
  `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`.
- `src/pq/mldsa65/mldsa65.{h,cpp}`: `VerifyMLDSA65`, exact lengths, context.
- `src/script/interpreter.{h,cpp}`: `SCRIPT_VERIFY_PQ`, `OP_CHECKPQCSIG`,
  67-shard reassembly, `SHA256(pk)` binding, BIP143 `SIGHASH_ALL`, context
  `RCPU-PQ-TX-v1`.
- `src/validation.cpp`: block/mempool flag wiring against
  `nPQActivationHeight`.
- `src/kernel/chainparams.cpp`: regtest 500, testnet 35000, mainnet 40000;
  ECDSA mainnet 145120.
- `src/test/pq_mldsa_tests.cpp`: KAT, tamper/truncation/context negatives,
  P2WSH script, 39999/40000, 34999/35000, 499/500, and block 500 spend.

## Evidence present

- NIST ACVP ML-DSA-65 deterministic pure KAT count 0 passes.
- One-bit signature tamper, truncated signature, extended signature, short
  shard count, and wrong context all fail.
- A real ML-DSA-signed P2WSH spend is rejected in a candidate block at 500
  before activation and accepted once `SCRIPT_VERIFY_PQ` is enabled.
- CI: build, build-gui, make-check and functional tests pass for the block
  test commit.

## Open findings

1. **Internal sign-off is still required.** The project decision is to rely on
   internal audit and not to require a paid external audit. The wrapper and the
   pinned PQClean code still need an internal cryptographic review; that review
   is not an independent third-party audit.
2. **KAT coverage is one vector.** Additional NIST counts and malformed
   encodings should be run before release.
3. **No fuzz target yet** specifically for the PQ template/shard parser. Add
   one before treating the parser as hardened.
4. **No PQ wallet/address support.** Users cannot construct or sign PQ
   outputs with the wallet; raw script construction only.
5. **No migration/sweep tool.** Old CT/ECDSA UTXOs must be moved before the
   sunset heights; this is not implemented.
6. **P2SH-P2WSH nested PQ is not enabled.** The direct P2WSH path is the only
   consensus path.
7. **Testnet height 35000 must be checked against its live tip.** If the tip
   is already at or above it, the value must be moved before any release.
8. **Mainnet 40000 is a hard deadline.** If the internal audit, wallet, or
   migration work is not ready, the height must be moved before the chain
   reaches it.
9. **Replay analysis:** a PQ spend is `BAD_OPCODE` on old nodes, so it cannot
   be replayed onto the pre-activation chain. Pre-activation ECDSA
   transactions remain replayable across both chains as before; after the
   ECDSA sunset the new chain rejects them. No new replay class was found,
   but this needs review alongside the migration tool.
10. **Code-separator scriptCode:** the first version passed the whole
    witness script to `CheckPQSignature`; it now passes
    `CScript(pbegincodehash, pend)`, matching `EvalChecksigPreTapscript`.
    This matters if a PQ opcode is used after `OP_CODESEPARATOR`.
11. **CT migration path:** `sweep-to-pq.ps1` handles transparent UTXOs only.
    At `nCTSunsetHeight` old confidential outputs freeze. The wallet now
    supports an exact confidential-input to explicit-PQ spend by adding a
    zero-value confidential balancing change; `wallet_confidential.py` covers
    the explicit-recipient case. The remaining operational requirement is to
    run the CT sweep on testnet and confirm the decoded PQ output is explicit
    P2WSH before mainnet.
12. **Testnet tip check:** the 35000 testnet schedule must be compared with
    the live testnet tip before release. If it is already past, move it.

## Release gates

- internal audit sign-off (a paid external audit is optional and not required
  by the project decision);
- additional KAT/negative/fuzz evidence;
- testnet activation and node/pool rehearsal;
- migration wallet/tool and replay review;
- no mainnet activation before all of the above.
