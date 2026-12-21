# PQ CT STARK / FRI internal soundness review

Status: internal code review, 2026-12-16. This is not a formal cryptographic
proof and not an independent audit. It records what was checked, the current
parameter argument, and the residual risk that still needs an explicit project
decision.

## Scope

Reviewed:

- `src/pqct/stark.cpp` - trace, masking, quotient, linear combination, verifier;
- `src/pqct/fri.cpp` / `fri.h` - FRI folding, query generation, final check;
- `src/pqct/transcript.cpp` - transcript absorption and field sampling;
- `src/pqct/merkle.cpp` - tree opening and verification;
- `src/test/pqct_stark_tests.cpp` and `src/test/pqct_stark_proof_tests.cpp` -
  tamper, degree-bound, masking-seed and proof-serialization coverage.

## Current parameters

| Parameter | Value |
|---|---:|
| Trace length (minimum) | 128 |
| Extension factor | 512 |
| FRI degree factor | 16 |
| Rate `degree_bound / domain_size` | 1/32 |
| STARK/FRI queries | 26 |
| Mask degree | 128 |
| Field | Goldilocks, `2^64 - 2^32 + 1` |

The STARK binds `proof.fri.roots[0]` to `proof.l_root` and requires the exact
trace length, domain size, degree bound and query count. The FRI transcript
absorbs every layer root, the final-layer commitment root, and the final
value; query indices are derived from that transcript. For v5 the FRI
transcript additionally absorbs a digest squeezed from the outer STARK
transcript after the l_root, so query indices are bound to the statement,
context, weights and trace/quotient/l commitments. The terminal layer is
committed and every value is checked against `proof.final_value`, so the
old "32 terminal positions with only 26 queried" gap is closed. Each FRI query
opens both `x` and `-x` at every layer, checks both Merkle paths, checks the
folding challenge chain, and compares the final folded value with
`proof.final_value`. The outer binding does not by itself remove all
mask/l_root grinding; that remains a formal-analysis item.

## Code review observations

- The FRI verifier checks the number of rounds, query count, exact query indices,
  path lengths, leaf openings, folding consistency, and the final value. Tests
  cover tampered leaves/paths, roots, query indices, final values, truncated
  query lists, degree-bound violations, and domain separation.
- The STARK verifier checks the trace/quotient/l commitments, the exact query
  count and domain parameters, the boundary relation, the masked constraint
  identity, the quotient relation, and the linear combination against the FRI
  first-layer value.
- v2.0.1 adds explicit `Z_T(x) != 0` guards in both the prover and verifier and
  a regression test for the current `T=128`, `shift=7` coset. The guards reject
  a malformed/future-parameter proof instead of relying on an implicit
  non-zero assumption.
- The verifier does not establish zero-knowledge by itself; the masking and the
  fresh randomness seed are part of the argument.
- `PQCTSTK4` serialization canonicality and duplicates are separate review
  items and are covered by the existing proof-serialization tests.

No direct implementation defect was found in the reviewed FRI/STARK verification
logic. This is not evidence that the protocol is formally sound or
zero-knowledge.

## Soundness argument under the point-check heuristic

The current design is a FRI-based STARK with rate `1/32` and 26 queries. Under
the conditional query heuristic used by the implementation:

```
per-query failure probability ~= rate = 2^-5
26-query failure probability ~= (2^-5)^26 = 2^-130
```

However, that is only a conditional term. Constraint batching uses 318 weights
from a single Goldilocks transcript squeeze; Goldilocks has about 64 bits, so
the algebraic batching term alone is bounded by about `2^-64` regardless of the
query count. The current accepted security target is therefore approximately
64 bits, not 128 bits. The earlier "about 130 bits" description was an
overstatement.

With the terminal layer now committed and checked constant, the FRI terminal
position gap is removed. The remaining FRI argument is still based on the
point-check heuristic/Johnson-style estimates and has not been established by
a formal low-degree soundness proof. A formal review must account for the
folding-layer soundness terms, the exact distance parameter, the composition of
constraint checks with the quotient/linear combination, and the fact that the
verifier opens two trace rows per query.

## Zero-knowledge observations

Each trace column is blinded with a degree-128 mask polynomial multiplied by
`z(x) = x^trace_length - 1`, which vanishes on the trace domain. The quotient
randomizer is also a degree-128 polynomial. With 26 queries, the prover opens
two trace rows per query (52 trace points per column), so the current mask
degree exceeds the number of opened trace points; this is the intended masking
argument. The quotient randomizer is hidden at the 26 quotient query points.

The prover randomness seed must be fresh for every proof. The wallet uses a
fresh 32-byte strong-random seed when building a PQ CT transaction, and the
tests check that two different seeds produce different trace commitments while
both proofs verify. Reusing a seed would reuse masks and can destroy privacy.

No formal zero-knowledge theorem has been established for the masking,
quotient randomizer, FRI openings, and transcript composition. In particular,
the mask degree and the query count must be re-evaluated if either parameter
changes, and the probability distribution of the FRI openings has not been
formally analysed.

## Residual risk and recommendation

1. The high finding "STARK zero-knowledge and soundness argument not formally
   established" remains open.
2. The accepted target is approximately 64-bit security, capped by the
   Goldilocks field and the single batching/lincomb challenge. This is a risk
   acceptance, not a formal proof, and not a 128-bit claim.
3. If a higher assurance target is required, options are to increase the query
   count (for a larger heuristic margin at the cost of proof size), reduce the
   rate, or obtain a formal/external FRI analysis. A full replacement with a
   previously reviewed FRI/STARK implementation would be a larger change.
4. The current `PQCTSTK4` proof is 314,012 bytes; changing query counts or the
   rate directly increases that size and must be evaluated together with the
   proof-size/DoS finding.
5. Seed lifecycle remains an operational requirement: every proof must use a
   fresh seed, and the seed must not be logged or reused.

This review closes no high finding by itself. It provides the internal evidence
needed for an explicit accept/reject decision on the remaining soundness and
zero-knowledge risk.

Project decision (2026-12-16): the project owner accepted the current
approximately 64-bit security target and the absence of a formal FRI
soundness/ZK proof as an internal residual risk. This acceptance is not a
formal proof or an independent audit and does not cover the remaining open
audit findings.

v2.0.5 follow-up (2026-12-16): exact-value static assertions now pin the
extension factor, FRI degree factor, query count, minimum trace length and mask
degree. A retune must update those assertions and this review deliberately; the
formal FRI soundness/ZK proof (H-2) remains open.

v2.0.7 follow-up (2026-12-17): the FRI terminal layer is now committed in
`FriProof` and every terminal value is checked constant. The proof serialization
is `PQCTSTK4` (314,012 bytes in the current test fixture). H-2 remains open as
a formal soundness/ZK analysis gap; the accepted security target is
approximately 64 bits.

v5 candidate follow-up (2026-12-18): `PQCTSTK5` is implemented as two
independent `PQCTSTK4` instances with separate mask seeds, transcripts and FRI
domains. The measured candidate proof is 633,584 bytes in the test fixture.
The intended target is approximately 128-bit under a parallel-repetition
argument (the product of the two independent v4 bounds). This is **not yet a
formal proof**; parallel-repetition composition, FRI low-degree terms, masking
and zero knowledge still require human cryptography review beyond the
AI-assisted internal record. Independent external review remains an open
improvement item, not a current gating requirement. No v5 activation height is
scheduled, and the v4 mainnet activation remains disabled.
