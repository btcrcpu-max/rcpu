# PQCT v5 FRI soundness dossier (2026-12-31)

Status: **candidate / conditional argument**, not a formal proof, not an external
audit. Mainnet v5 is scheduled at 100000 by v2.5.3.

## 1. Parameters and target

The v5 verifier uses two independent `PQCTSTK4` instances. Each instance has:

| Parameter | Value |
|---|---:|
| Field | Goldilocks, `q = 2^64 - 2^32 + 1` |
| Rate | `rho = 1/32` |
| Extension factor | 512 |
| FRI degree factor | 16 |
| FRI queries | 26 |
| Terminal layer | 32 values, all equal to one final value |
| Mask degree | 128 |
| Minimum trace length | 128 |

The target is a **classical** parallel-repetition target of about 2^-128. It is
not a 128-bit quantum claim and not a formally proved level.

## 2. Conditional per-instance bound

Under the following assumptions:

1. the low-degree test is analyzed for Reed-Solomon rate `rho = 1/32` with the
   conservative list-decoding gap `delta = 1 - sqrt(rho)`;
2. the query positions are independent uniform positions in the domain;
3. the outer batching/linear-combination challenge behaves as a uniform field
   element (error `1/q`);
4. the FRI transcript is modeled by a random oracle and the prover cannot
   predict a challenge before committing;

the per-instance soundness error is at most

```text
field/batching term:  1/q                 ~= 2^-64
FRI query term:       rho^(26/2)          = 2^-65
per-instance bound:   max(2^-64, 2^-65)   ~= 2^-64
```

The `rho^(q/2)` expression is the conservative per-query bound `sqrt(rho)` per
query at the list-decoding radius, raised to 26 queries. It is the same heuristic
recorded in `src/pqct/stark.cpp`; it is not a substitute for the exact FRI
theorem for this code/rate/terminal-layer combination.

For two instances with independent challenges/domains:

```text
dual target:  (2^-64) * (2^-64) ~= 2^-128
```

The independence condition is essential. The code uses distinct seeds,
transcript domains and FRI domains, and the tests reject reuse of the first
proof in the second slot and swapping the two proofs. Code-level domain
separation is not itself a mathematical proof of independence.

## 3. What is not established

- The exact FRI low-degree/Johnson theorem for rate 1/32, 26 queries and the
  terminal constant-layer rule.
- A standard-model Fiat-Shamir argument. The current argument is in the
  random-oracle model.
- A zero-knowledge simulator for the masks, randomizer and opened positions.
- A formal AIR completeness proof in addition to the static coverage table.
- Quantum-adversary security.

## 4. Commitment arithmetic

`CommitAmount` returns four Goldilocks lanes (256 bits). The opening domain is
2^120 (56-bit amount plus 64-bit blinding). The report's revised 2^120 figure is
the opening-domain/preimage search cost, not a generic collision bound; a random
256-bit output has a generic collision bound around 2^128 and collisions are not
expected merely because the input domain is 2^120. The separate lack of
script/outpoint binding in the commitment is a real issue (M-2) and is not
fixed by this arithmetic.

## 5. Gate result

The candidate bound is consistent with a **64-bit per-instance / 128-bit dual**
target only under the listed assumptions. This dossier is not a formal proof
or external audit. The assumptions and residual ZK risk are accepted in the
internal risk-acceptance record
`doc/pqct-v5-risk-acceptance-2027-01-01.md`, which is the current decision.
H-2 is internally closed on that conditional basis; mainnet v5 remains at the
recorded 100000 height.
