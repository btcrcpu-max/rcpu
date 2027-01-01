# PQCT v5 H-2 closure dossier (2026-12-31)

Status: **conditionally closed via Route A** by the project owner on
2026-12-31, subject to the recorded random-oracle, dual-proof independence and
ZK residual-risk assumptions. This is internal evidence, not a formal proof,
not a human cryptography review, and not an external audit. Mainnet v5 is
**scheduled at 100000** (`nPQCTV5ActivationHeight = 100000`) by v2.5.3 under
the Route A conditional internal GO.

This dossier is the working closure record for the H-2 gate in
`doc/h2-v5-gate-2026-12-24.md`. It separates what the code does, what the
current tests establish, and what still requires mathematical or independent
implementation evidence.

The current FRI argument is recorded in
`doc/pqct-v5-h2-fri-soundness-2026-12-31.md`; the authoritative internal
decision is `doc/pqct-v5-risk-acceptance-2027-01-01.md`.

## 1. AIR constraint coverage

The v5 proof verifies both instances of the `PQCTSTK4` AIR. The reduced trace
columns and their constraints are:

| Trace column | Constraint family | Effect |
|---|---|---|
| `amount` | bit decomposition and `amount = sum(bit_i * 2^i)` | binds \(0 \\le amount < 2^{56}\) |
| `blinding` | initial state and Poseidon2 state chain | binds the commitment opening |
| `bits[0..55]` | `bit_i^2 = bit_i`; sum equals amount | range and canonical decomposition |
| `states[0]` | `[domain, amount, blinding, 1]` | initial Poseidon2 state |
| `states[1..31]` | `states[j+1] = ApplyStep(states[j], j)` | full Poseidon2 trace |
| final `states[31]` | equals public commitment lanes | public output/input commitment binding |
| `prefix` | starts at 0; increments/decrements by input/output amount; ends at `fee` | value conservation |
| `boundary` | `prefix - interpolant - boundary * (x-1)(x-x_boundary) = 0` | boundary polynomial |
| `quotient_randomizer` | `c_total = c + Z_T(x) * randomizer`; quotient identity | quotient randomization |

The constraints are multiplied by `active = is_input + is_output` for the
statement rows. Padding rows are not used to compute the public commitment or
the balance prefix; `PqctAir::CheckTrace` additionally requires their amount,
bits and commitment columns to be zero. No witness variable that changes the
public statement is intentionally left unconstrained in this static review.

Evidence:

- `src/pqct/stark.cpp` (`EvaluateConstraints`, `VerifyPqctStarkWithDomains`)
- `src/pqct/air.cpp` (`PqctAir::CheckTrace`) — a separate direct trace checker
- `src/test/pqct_air_tests.cpp` mutation tests (bits, amount, state, blinding,
  prefix, input flags, inactive rows, commitment)
- `src/test/pqct_stark_proof_tests.cpp` proof/domain/context mutations

This is not a formal proof of AIR completeness. A formal reviewer must still
show that the constraints above imply the intended statement for every trace,
including the inactive-row treatment.

## 2. FRI parameter arithmetic

Current v4/v5 instance parameters:

| Item | Value |
|---|---:|
| Field | Goldilocks, about 64 bits |
| Extension factor | 512 |
| FRI degree factor | 16 |
| Rate | 1/32 |
| FRI queries | 26 |
| Terminal layer size | 32 |
| Mask degree | 128 |
| Minimum trace length | 128 |

Under the conservative list-decoding heuristic, one query contributes about
`-log2(sqrt(rate)) = 2.5` bits; 26 queries give about 65 bits. The field and
batching/lincomb challenge contribute about 64 bits per instance. Thus the
per-instance cap is about 64 bits, and the v5 target is the product of two
instances (about 128 bits) only if the two challenge sets are independent.

The v5 code uses distinct transcript domains `pqct-stark-v5-a`/`-b`, distinct
FRI domains `pqct-stark-v5-fri-a`/`-b`, and independently derived mask seeds.
Tests reject reusing the first proof in the second slot and swapping the two
proofs.

Unresolved: a complete FRI low-degree/Johnson soundness theorem with exact
folding, terminal-layer and query terms; the current arithmetic is a heuristic,
not the theorem.

## 3. Fiat-Shamir, zero knowledge and independence

- Fiat-Shamir is analyzed only in the random-oracle model. A standard-model
  proof is open.
- The mask/randomizer and opened-position distribution are not accompanied by a
  formal zero-knowledge simulator analysis.
- The parallel-repetition argument assumes independent challenge sets and
  round-by-round soundness. The code implements domain separation, but that
  implementation is not itself a mathematical proof of independence.
- An AIR structural defect would not be repaired by parallel repetition: if an
  input/witness freedom is not constrained, two copies still accept a false
  statement. The static coverage table above is therefore a required input to
  the closure, not a substitute for it.

## 4. Independent implementation status

- `PqctAir::CheckTrace` is a separate direct AIR/trace checker from the
  STARK constraint evaluator, and is exercised by mutation tests.
- `contrib/pqct-v5-reference/air_reference.py` is an independent Python
  implementation of Goldilocks, the width-8 Poseidon2 permutation, the
  commitment, and the direct AIR trace checks for the v5 fixture. Its mutation
  suite rejects blinding, amount and prefix changes.
- `contrib/pqct-v5-reference/fri_reference.py` independently verifies the
  FRI proof fixture generated by `pqct_stark_tests/fri_reference_fixture`
  (SHA-256 transcript/Merkle, folding, query derivation, terminal layer).
  Its mutation suite rejects wrong domain, final value and query opening.
- `contrib/pqct-v5-reference/stark_reference.py` is a full independent
  `PQCTSTK5` verifier. It parses the wire format, rebuilds public data and the
  context digest, verifies both STARK instances with separate domains, checks
  Merkle openings, AIR constraints, boundary/quotient relations, L linear
  combinations, FRI and statement/context binding. It accepts the C++-generated
  v5 fixture and rejects context and fee mutations.
- No proof-size or verification-cost regression is introduced by this dossier;
  mainnet v5 activation is scheduled at 100000 (conditional internal risk
  acceptance, v2.5.3).

## 5. Gate decision

H-2 is **conditionally closed via Route A** by the owner's recorded decision.
The evidence supports the AIR coverage review, independent AIR/FRI/STARK
implementations and the stated parallel-repetition target. The remaining
formal FRI/FS/ZK and AIR proof obligations are explicitly covered by the
accepted assumptions and residual-risk record, not by a formal theorem.
Therefore:

- `nPQCTV5ActivationHeight` is 100000 on mainnet by v2.5.3;
- testnet v5 remains at 40000 for rehearsal;
- v2.5.3 is the release that records the conditional closure evidence and sets
  the new height; any further height change requires another release.

## 6. Next closure steps

1. Write the exact FRI low-degree/Johnson theorem and instantiate it for
   rate 1/32, 26 queries and the terminal-layer rule.
2. Produce a standard-model Fiat-Shamir argument for the transcript, or record
   an explicit risk acceptance that cannot be described as a formal proof.
3. Complete the AIR completeness proof, including inactive rows and the
   boundary/quotient columns.
4. Complete ZK simulator and mask/opened-position analysis.
5. Run differential test vectors across both implementations and record the
   residual risk decision.
