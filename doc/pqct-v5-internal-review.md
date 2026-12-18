# PQ CT v5 internal cryptography review record

Status: **internal review draft for reviewer/project-owner sign-off**. Date:
2026-12-18. This is not an independent external audit and not a formal
cryptographic proof.

## Scope

Reviewed the unscheduled v5 candidate on top of v2.0.11:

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
- Before `nPQCTV5ActivationHeight`, a v4 proof is required. At and after the
  height, a v5 proof is required; v4 proofs are rejected.
- `nPQCTActivationHeight` still gates the PQ CT transaction family. Mainnet
  remains `INT_MAX` for v4; testnet v4 remains at 35000; regtest v4 is 500 and
  regtest v5 rehearsal is 600.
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
3. **High, open — H-1 cost/DoS.** A single-host measurement shows about
   314,012 B -> 633,584 B proof size and about 2x prove/verify cost. Worst-case
   input/output proof size, memory, P2P/mempool/block-weight behavior and
   target-hardware measurements remain open.
4. **Medium, open — proof-format reporting.** `getblockchaininfo` and startup
   logging still report `PQCTSTK4`. They need v5-aware wording before a v5
   activation.
5. **Medium, open — mainnet activation configuration.** v5 is unscheduled.
   A future release must set both mainnet `nPQCTActivationHeight` and
   `nPQCTV5ActivationHeight`; setting only the v5 proof-format height will not
   open the v4-version transaction family.
6. **Medium, open — transition wallet support.** After v5 activation, v4
   proofs are rejected. Old wallets, GUI builds, explorers and pool software
   must upgrade; no v4-proof grace period is currently specified.
7. **Low — public security wording.** The target is approximately 128-bit
   classical parallel repetition. The underlying field remains 64-bit
   Goldilocks; no 128-bit quantum-security claim is supported.
8. **Low — external review not performed.** Independent external cryptography
   review remains a future improvement item, not a current gate, but the
   project must not describe the result as independently audited.

## Recommendation and decision

- Internal code/design recommendation: **no blocking defect found; proceed to
  target-hardware measurement and testnet rehearsal preparation after a separate
  internal reviewer signs this record.**
- Mainnet activation is **not approved by this draft**. It requires the
  remaining findings to be resolved or explicitly risk-accepted, a chosen
  activation height, a release/upgrade plan, and project-owner sign-off.
- External independent review: **not completed; future improvement item.**

## Sign-off

| Role | Name | Date | Decision |
|---|---|---|---|
| Implementation author | RCPU developers | 2026-12-18 | Prepared draft |
| Internal cryptography reviewer | __________ | __________ | Pending |
| Project owner risk acceptance | __________ | __________ | Pending |

The reviewer must be separate from the implementation author for this record to
count as an internal review. This record is not an independent audit.
