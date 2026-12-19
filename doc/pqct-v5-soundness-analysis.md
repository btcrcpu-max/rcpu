# PQ CT v5 parallel-repetition soundness analysis (AI-assisted internal review)

Status: **AI-assisted internal soundness/ZK review completed 2026-12-19; not a
formal proof, not a human cryptography review, not an external audit**. The
project owner accepted the internal-audit route and scheduled mainnet v5 at
60000; external cryptography audit is not required by that decision.

This document records the argument for the v5 `PQCTSTK5` construction: two
independent `PQCTSTK4` proof instances evaluated by the same verifier, each with
its own mask seed, transcript domain and FRI domain. The v4 construction remains
approximately 64-bit by the Goldilocks batching-challenge cap.

## 1. Statement and construction

Let `R` be a PQ CT statement and let `V4` be the existing STARK/FRI verifier.
`R` is false when the prover cannot produce a valid witness that satisfies the
AIR and balance equations. For a fixed `R`, let

- `P1` be the v4 prover under transcript domain `A` and FRI domain `A'`;
- `P2` be the v4 prover under transcript domain `B` and FRI domain `B'`;
- `V5(R, (pi1, pi2)) = V4(R, pi1; A, A') AND V4(R, pi2; B, B')`.

The prover derives two independent mask seeds from the wallet's fresh 32-byte
proof seed. The transcript and FRI domains are distinct constants. The two
instances may commit to the same trace or different traces; soundness does not
require the trace roots to differ.

## 2. Reduction sketch under the random-oracle model

Assume, as the v4 review does, that the Fiat-Shamir transcript is modeled by a
random oracle and that the v4 verifier's soundness error for a fixed false
statement is at most `eps` (the current v4 review establishes only an
approximately 64-bit algebraic term, not a full FRI proof).

For any polynomial-time prover producing `(pi1, pi2)` for fixed false `R`:

1. `Pr[V4(R, pi1; A, A') accepts] <= eps`.
2. Condition on any transcript and any first proof `pi1`. Because `P2` uses
   independent domains `B, B'`, its Fiat-Shamir and FRI challenges are
   independent random-oracle outputs for the second transcript. The prover may
   adapt `pi2` after seeing the first proof, but it cannot predict the second
   instance's challenges before committing to `pi2`.
3. Therefore `Pr[V4(R, pi2; B, B') accepts | pi1, H] <= eps`.
4. The event `V5` accepts is the intersection of the two events, so
   `Pr[V5 accepts] <= Pr[first accepts] * eps <= eps^2`.

If `eps` is approximately `2^-64`, the candidate target is approximately
`2^-128`. The argument is a standard parallel-repetition composition; the
independence of the two domains is essential. Reusing one proof in both slots
must fail because the second verifier uses a different transcript/FRI domain
(covered by the domain-reuse regression test).

## 3. What this argument does not establish

1. **It is not a full v4 soundness proof.** The current v4 review records an
   accepted approximately 64-bit algebraic target and a heuristic FRI query
   term. The v5 argument only squares the per-instance bound if that bound and
   the independence conditions hold. It does not fix an unproven FRI
   low-degree/Johnson argument.
2. **Fiat-Shamir in the standard model is not proved.** The argument uses the
   random-oracle model. A standard-model proof for this STARK/FRI transcript is
   still open.
3. **The FRI soundness terms need separate accounting.** The algebraic
   batching term, FRI folding terms, terminal layer, query composition and
   masking must each be bounded for both instances. They cannot simply be
   multiplied by inspection.
4. **Zero knowledge is not proved.** Each instance uses independent masks and
   randomizers; the composition of the two masked proofs with independent
   randomness is expected to preserve zero knowledge under a simulator
   composition argument, but the simulator, mask degree and opened-position
   distributions still need formal analysis.
5. **Quantum-adversary security is not claimed.** The underlying field remains
   Goldilocks (about 64 bits per instance). The 128-bit target here is a
   classical parallel-repetition target. A separate analysis is required before
   claiming a 128-bit quantum security level for the proof system.
6. **Implementation defects are out of scope.** Serialization, witness
   validation, domain separation and proof verification are covered by tests,
   not by this argument.

## 4. Internal review completion and residual formal gaps

Completed for the internal-audit route:

- review of the two-instance construction and exact verifier conjunction;
- domain-separation review for transcript, FRI, mask/seed derivation and proof
  serialization;
- checks covering reuse of the first proof in the second domain, malformed
  proof lengths and both-instance verification;
- zero-blinding public-output test, v4-note-to-v5-spend migration test and a
  six-v5-transaction-plus-coinbase regtest block-capacity test;
- S1 target-host proof timing, memory and transaction-weight measurements;
- external audit was replaced by the project-internal audit route on
  2026-12-19; this is not an independent audit.

Still open as formal-mathematics gaps:

- a complete v4 STARK/FRI low-degree/Johnson soundness proof with exact FRI
  terms;
- a standard-model Fiat-Shamir proof (the argument above is in the random-oracle
  model);
- a formal zero-knowledge simulator and mask/opened-position distribution
  analysis;
- a proof for quantum-adversary security. The current target is approximately
  128-bit classical parallel repetition, not 128-bit quantum security.

`PQCTSTK5` remains a target-based construction, not a formally proved 128-bit
system. The project owner accepted this internal review and the residual formal
gaps when scheduling mainnet v5 at height 60000; this risk acceptance does not
turn the review into a formal proof or a human independent audit.
