# PQCT v5 Route A closure proof draft (2026-12-31)

Status: **proof draft for internal review**. Not a formal machine-checked
proof, not an external audit, and not by itself an approval to re-enable v5.
Mainnet `nPQCTV5ActivationHeight` is scheduled at 100000 by v2.5.3.

This document is the Route A attempt: keep the current `PQCTSTK5` two-instance
Goldilocks construction and try to close H-2 by making its assumptions and
arguments explicit. It is intentionally conservative: where a statement is not
proved, it is marked as an assumption or an open item.

## 1. Statement

Let `R` be a PQ CT statement: input commitments, output commitments and fee.
A witness consists of input/output amounts and blindings. The AIR additionally
requires a `Poseidon2` trace over the commitment openings.

The v5 claimant must show:

1. the AIR is complete for the intended relation;
2. the STARK/FRI verifier has the claimed per-instance soundness;
3. the two instances compose to the intended dual-proof target;
4. the verifier's binding and domain separation prevent cross-instance reuse.

## 2. AIR completeness

For each active row, the AIR checks:

- `bit_i^2 = bit_i`;
- `amount = sum(bit_i * 2^i)`;
- `state[0] = [domain, amount, blinding, 1]`;
- `state[j+1] = ApplyStep(state[j], j)`;
- `state[31] = public commitment`;
- `prefix` transitions by the input/output amount, starts at 0 and ends at
  `fee`.

### Lemma 2.1 (bit and amount)

If `x^2 = x` in the Goldilocks field, then `x in {0,1}`. Therefore every
`bit_i` is 0 or 1. The amount equation then gives
`0 <= amount < 2^56`. The no-wrap budget (input and output sums below the
field modulus) makes field equality equivalent to integer equality.

### Lemma 2.2 (opening)

The initial state and deterministic Poseidon2 state chain determine the
opening `(amount, blinding)` for each active row. The final-state equality with
the public commitment is exactly `CommitAmount(amount, blinding)` for that row.
Thus any accepting trace yields openings of all input and output commitments.

### Lemma 2.3 (balance)

By induction over rows, `prefix` is the integer running balance. The final
prefix equals `fee`, so:

```text
sum(input amounts) - sum(output amounts) = fee.
```

### Lemma 2.4 (padding)

Rows with `is_input = is_output = 0` are multiplied by `active = 0` in the
statement constraints. Their amount, bits, states and commitments do not enter
the public statement or balance. `PqctAir::CheckTrace` additionally forces
padding amount/bits/commitments to zero. Padding therefore cannot create an
extra statement-opening freedom.

### Conclusion

For every valid witness there exists an accepting trace, and every accepting
trace (assuming the STARK low-degree test is sound) yields a valid balance and
openings for the public commitments. The static mapping is implemented in
`src/pqct/stark.cpp` and checked independently by
`contrib/pqct-v5-reference/air_reference.py`.

This proves AIR **relation completeness**, not the full STARK soundness theorem.
A formal proof must still justify the polynomial identity, random-point
constraints and padding treatment.

## 3. Per-instance FRI soundness

Assumptions:

- the evaluation domain is a multiplicative subgroup of the Goldilocks field
  with rate `rho = 1/32`;
- the low-degree test uses 26 independent query positions;
- the prover commits before seeing query positions and fold challenges;
- the FRI proof has the constant terminal layer as implemented;
- the list-decoding radius is the conservative `delta = 1 - sqrt(rho)`.

### Lemma 3.1 (FRI list-decoding form, standard theorem to instantiate)

Let `L` be the trace-length multiplicative subgroup, let
`C = RS[L, k]` be the Reed-Solomon code of rate `rho = k/|L| = 1/32`, and let
`f : L -> F` be at distance at least `delta = 1 - sqrt(rho)` from `C`. For the
standard FRI folding transcript with `r = log2(k)` rounds, `26` independent
query pairs, and a constant terminal layer, if the prover commits before the
fold/query challenges and the challenges follow the FRI list-decoding
theorem, the acceptance probability is at most the FRI list-decoding bound
plus the transcript/field terms. At the list-decoding radius, the per-query
factor is `sqrt(rho)`, hence the `q = 26` query term is

```text
rho^(q/2) = (1/32)^13 = 2^-65.
```

This is the standard FRI low-degree-test theorem in list-decoding form
(Ben-Sasson et al., FRI; the ethSTARK security analysis). It must be
instantiated with this repository's exact extension factor, folding schedule,
terminal-layer rule and query selection before it is a formal theorem for
this code.

Under the standard FRI low-degree-test theorem, with a word at distance
`delta` or more, one random query succeeds with probability at most
`sqrt(rho)`; 26 independent queries therefore give at most
`rho^(26/2) = 2^-65`.

The outer constraint batching and L linear-combination challenges are
probabilistic over the Goldilocks field: a nonzero combination is zero with
probability at most `1/|F|`, approximately `2^-64`. Hence the per-instance
soundness deficit is at most

```text
max(1/|F|, 26 * FRI-query error) ~= 2^-64.
```

A complete proof must instantiate the FRI theorem for this exact rate,
extension/folding ratio, terminal layer and query selection. The current
document records the parameter arithmetic, not a derivation of that theorem.

## 4. Dual-proof composition

Let `E1` and `E2` be the acceptance events of the two instances. The verifier
requires `E1 AND E2`. If the two instances use independent challenge oracles
and each has failure probability at most `2^-64`, then

```text
Pr[E1 AND E2] <= Pr[E1] * Pr[E2] <= 2^-128.
```

The code implements separate seed derivation, transcript domains and FRI
domains, and tests reject proof reuse and swapping. Independence of the two
challenge oracles and round-by-round soundness are assumptions, not conclusions
of the current code.

## 5. Fiat-Shamir and zero knowledge

The proof is analyzed in the random-oracle model. A standard-model
Fiat-Shamir theorem for this transcript is not established. The masks,
quotient randomizer and opened positions have not been accompanied by a
complete ZK simulator proof. The current mask degree is 128 and the two
instances have independent mask seeds; those implementation facts do not
replace the simulator argument.

## 6. Remaining closure requirements

Route A can be closed internally only when:

1. the FRI theorem above is instantiated for the exact implementation
   parameters;
2. the AIR completeness argument is accepted by an internal reviewer;
3. the random-oracle assumption is explicitly accepted (or a standard-model
   theorem is supplied);
4. the ZK simulator or an explicit ZK risk acceptance is recorded;
5. the independent AIR/FRI/STARK verifiers and fixture are accepted as
   differential evidence;
6. an internal sign-off records the residual risk and the later activation
   height.

Until then the H-2 decision remains **NO-GO** and mainnet v5 remains disabled.
