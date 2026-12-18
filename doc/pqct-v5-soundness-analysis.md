# PQ CT v5 parallel-repetition soundness analysis (review draft)

Status: **AI-assisted internal review draft, not a formal proof, not a human
cryptography review, not an external audit**. Date: 2026-12-18.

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

## 4. Required evidence before activation

- formal v4 STARK/FRI soundness and ZK analysis (or a reviewed equivalent);
- a formal parallel-repetition theorem using the exact two-instance verifier;
- domain-separation proof for transcript, FRI, seed and query generation;
- AI-assisted internal review of the composition and FRI parameters (no human
  cryptography reviewer has independently reviewed it; an independent external
  review remains an open improvement item, not a current gating requirement);
- H-1 measurements for the doubled proof size and verification CPU;
- a testnet activation rehearsal and reproduced test vectors.

Until these are complete, `PQCTSTK5` is a candidate with a target, not a
proved 128-bit mainnet proof system. A completed AI-assisted review does not
make the result a human-reviewed, third-party-audited or formally proved
system.
