# PQ CT v5 AI-assisted internal review record

Status: **AI-assisted internal review completed; no human cryptography reviewer
performed an independent review**. Date: 2026-12-18. Project owner accepted the
internal-audit route and scheduled mainnet v5 at 60000 on 2026-12-19. This is
not an independent external audit and not a formal cryptographic proof; the
external-audit requirement was replaced by the internal-audit route.

## Scope

Reviewed the v5 candidate on top of v2.0.11; testnet activation is scheduled at
40000 and mainnet v5 is scheduled at 60000:

- `PQCTSTK5` two-instance proof construction and domain separation;
- v4/v5 proof serialization and validation;
- consensus/mempool activation plumbing (`nPQCTV5ActivationHeight`);
- transaction/wallet selection of v5 proofs;
- regtest rehearsal and current tests;
- the internal soundness reduction and cost documents.

Out of scope: exhaustive implementation audit, formal FRI/ZK proof, external
review, production hardware measurements, and general Bitcoin Core auditing.

## Reviewed behavior

- v5 keeps transaction version 4, PQ CT addresses, commitments and notes.
  It is a proof-format upgrade, not a new asset or address family.
- `PQCTSTK5` contains two `PQCTSTK4` proofs. Each instance uses an independently
  derived mask seed and distinct transcript/FRI domains. Reusing the first proof
  in the second slot is rejected by the domain-reuse regression test.
- Before `nPQCTV5ActivationHeight`, v4 transaction history is valid. At and
  after the height, transaction version 5 is required and v4 transactions are
  rejected. v5 carries the `PQCTSTK5` proof in the first input witness.
- `nPQCTActivationHeight` gates the v4 transaction family. Mainnet remains
  `INT_MAX` for v4; testnet v4 remains at 35000; regtest v4 is 500. Testnet v5
  is scheduled at 40000 and regtest v5 remains at 600.
- v5 proof validation is wired through `CheckTxInputs`, the standalone
  transaction validator, the UTXO-set path and the mempool height checks.
- `sendpqct` selects v5 when the next block reaches the configured v5 height.
  `BuildPqctTransaction` and `CWallet::CreatePqctTransaction` expose the
  optional v5 path.

## Findings

1. **No blocking implementation defect found in this review.** The reviewed
   oracle/domain separation, activation gate, proof parsing and signature path
   are internally consistent. This is not evidence of absence of all defects.
2. **High, open — formal soundness/ZK analysis.** The parallel-repetition
   argument is a random-oracle reduction sketch. The underlying v4 FRI
   soundness/zero-knowledge argument and the exact two-instance composition are
   not formally proved or independently reviewed.
3. **High, partially mitigated — H-1 cost/DoS.** On the S1 target host, v5
   proof generation is about 1.9x v4 and verification about 1.9x; proof sizes
   are 633,584 B for the 2-in/2-out fixture and 639,856 B for the
   50-in/50-out maximum, with about 367 MiB test-process peak RSS. The Scheme A
   witness candidate now carries the proof in witness and measured a
   about 660k–668k-weight private-transfer transaction, so a 4M block can hold
   about 5–6 v5 transactions. The withdraw/exit path is implemented in the
   Scheme A branch with a transparent output (about 651k–656k weight in
   regtest); P2P/mempool behavior under sustained load and review of the exit
   path remain open. See
   [pqct-v5-target-hardware.md](pqct-v5-target-hardware.md).
4. **Medium — proof-format reporting, resolved in the current branch.**
   `getblockchaininfo` now reports `PQCTSTK5` when the next block reaches
   `nPQCTV5ActivationHeight`, and startup logging lists both formats. The
   regtest functional test asserts v4 before and v5 at the rehearsal height.
5. **Medium — mainnet activation configuration.** Mainnet v5 is scheduled at
   60000 and testnet v5 at 40000. A release containing the mainnet height and
   node/wallet upgrade coordination is still required; mainnet
   `nPQCTActivationHeight` remains `INT_MAX` so v4 never opens.
6. **Medium, open — transition wallet support.** After v5 activation, v4
   transactions are rejected. Old wallets, GUI builds, explorers and pool
   software must upgrade; no v4 grace period is currently specified.
7. **Low — public security wording.** The target is approximately 128-bit
   classical parallel repetition. The underlying field remains 64-bit
   Goldilocks; no 128-bit quantum-security claim is supported.
8. **Low — external review not performed.** Independent external cryptography
   review remains a future improvement item, not a current gate, but the
   project must not describe the result as independently audited.

## Recommendation and decision

- AI-assisted code/design recommendation: **no blocking implementation defect
  found; the internal soundness/ZK review is complete for the internal-audit
  route, with the formal-proof gaps recorded in
  [pqct-v5-soundness-analysis.md](pqct-v5-soundness-analysis.md).**
- The AI-assisted internal review is **not** a human cryptography review and
  does not satisfy an independence requirement. Formal proof gaps remain.
- Project-owner decision on 2026-12-19: mainnet v5 is scheduled at height
  **60000**; the internal-audit route and residual formal-proof gaps are
  accepted, and external independent review is not required.
- External independent review: **not completed; the project-owner decision
  replaced the external-audit requirement with the internal-audit route.**

## Sign-off

| Role | Name | Date | Decision |
|---|---|---|---|
| AI-assisted internal review | RCPU AI coding/review assistant (DeepSeek Harness) | 2026-12-18 | Review completed; findings recorded |
| Human cryptography reviewer | None | — | Not performed |
| Project owner risk acceptance | btcrcpu-max | 2026-12-18 | Accepted the AI-assisted review route and residual risks through chat authorization |
| Project owner mainnet schedule | btcrcpu-max | 2026-12-19 | Accepted the internal-audit route, scheduled mainnet v5 at 60000, and did not require external audit |

This is an AI-assisted internal record, not a human independent review and not
an independent audit. The project must not describe it as either.
