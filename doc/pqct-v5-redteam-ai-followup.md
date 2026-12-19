# v2.2.0 PQ CT v5 second-role AI red-team follow-up

Date: 2026-12-19. Review input: `pqct-v5-internal-redteam-ai.md`, second-role
AI red-team of RCPU Core v2.2.0 (`b42a4b5`), incremental scope
`v2.1.0..v2.2.0`.

## Outcome

The red-team report found no demonstrable exploit. The actionable gaps were
missing dynamic tests for v5 transparent-output tampering, dual-proof
tamper/swap, and a loose block-capacity assertion. The report's
`AcceptToMemoryPool` fast-path symmetry note was also addressed.

## Integrated changes

1. Added v5 transparent-output construction and tests in
   `src/test/pqct_tx_validation_tests.cpp`:
   - pure `PqctTransaction` validation for a v5 transparent output;
   - transparent commitment, script and amount tampering;
   - a consensus CTransaction-level `nValue` tamper that must fail through the
     rebuilt zero-blinding commitment/context check.
2. Added v5 dual-proof tamper and swap checks. The existing domain-reuse test
   now also covers swapping the two proof instances.
3. Tightened `wallet_pqct_v5_block_capacity.py`:
   - creates seven v5 transfers;
   - verifies the block includes six v5 transactions plus coinbase;
   - observed block weight 3,965,942;
   - verifies the seventh transaction remains in mempool and lands in the next
     block (weight eviction, not consensus invalidation).
4. Added the post-v5 v4 rejection to the `AcceptToMemoryPool` fast pre-check,
   matching the full `CheckTxInputs` path. This is a policy-path symmetry fix
   with no consensus change.
5. Corrected the new functional test imports to the helper names present in
   this repository.
6. Fixed the second-role test API usage exposed by CI (`trace_root`, actual
   `Commitment` assignment, and the current `CheckTxInputs` signature), and
   corrected the tamper-test comments/assertions so rejection is checked for
   the intended reason.
7. Added the inner-validator invariant
   `commitment == CommitAmount(transparent_amount, 0)` for v5 transparent
   outputs.
8. Added `nPqctFee <= MAX_MONEY` to the v4/v5 consensus shape checks.
9. Fixed the mempool standardness PQ-opcode scan to skip PQ CT transactions:
   v5 stores the proof in the first input's witness stack, and the legacy
   `stack.back()` scan could misinterpret proof bytes as a witness script and
   randomly reject valid v5 transactions with `too-many-pq-checks`.

### Policy-scan scope note

This is a relay-policy liveness issue, not a consensus invalidity: PQCT
blocks remain consensus-valid. The failure is proof-byte dependent, not
universal. The v2.2.0 main CI run 50454253357 executed the three v5 functional
tests and passed; a later seven-transfer capacity run observed one proof with 11
`OP_CHECKPQCSIG` bytes (policy limit 8). A 16-proof sample measured 0--4
opcodes per proof. The fix is still required because it randomly removes valid
v5 transactions from mempool relay.

## Verification

- `pqct_tx_validation_tests` and `pqct_stark_proof_tests`: 24 test cases passed.
- `txvalidation_tests/pqct_proof_witness_is_not_scanned_as_pq_script`:
  passed; a 20-byte `0xbb` witness item is skipped for PQCT and counted for a
  non-PQCT transaction.
- `wallet_pqct_v5_block_capacity.py`: passed; block weight 3,965,942 with seven
  block transactions (coinbase plus six v5) and one v5 left in mempool.
- The prior v4-to-v5 migration test and v5 transfer/withdraw tests remain in
  the suite.

## Remaining non-blocking items

- An old-wallet/new-node and new-wallet/old-node matrix test is still not
  automated (P2).
- The v5 witness/v4 witness confusion case is statically checked but still
  lacks a dedicated functional test (P2/P3).
- This is AI-assisted internal review, not a human cryptography review, formal
  proof or external audit. Formal soundness/ZK gaps recorded in
  [pqct-v5-soundness-analysis.md](pqct-v5-soundness-analysis.md) remain.
