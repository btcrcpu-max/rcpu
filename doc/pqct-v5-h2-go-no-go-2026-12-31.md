# PQCT v5 H-2 go/no-go decision (2026-12-31)

Decision: **conditional internal GO for Route A**, subject to the accepted
random-oracle, dual-proof independence and ZK residual-risk assumptions.
This is not a formal proof or external audit.

Proposed activation height: **100000** (not yet written to consensus). Mainnet
`nPQCTV5ActivationHeight` remains `INT_MAX` until a release sets it; testnet v5
remains at 40000 for rehearsal. See
`doc/pqct-v5-h2-conditional-go-2026-12-31.md`.

## Evidence available

- AIR constraint coverage table and mutation tests (`PqctAir::CheckTrace`,
  `pqct_air_tests`, `contrib/pqct-v5-reference/air_reference.py`).
- Independent Python FRI verifier (`fri_reference.py`) against a C++ fixture.
- Independent full `PQCTSTK5` verifier (`stark_reference.py`) against a
  C++-generated v5 fixture; context and statement mutations are rejected.
- Dual-proof domain/separation and proof/context tests in
  `pqct_stark_proof_tests`.
- FRI parameter dossier
  (`doc/pqct-v5-h2-fri-soundness-2026-12-31.md`) with a conditional 64-bit
  per-instance / 128-bit dual target.

## Why NO-GO

1. The FRI low-degree/Johnson soundness theorem for rate 1/32, 26 queries and
   the terminal constant-layer rule is not formally established.
2. The Fiat-Shamir argument is in the random-oracle model; a standard-model
   argument is open.
3. A formal ZK simulator and mask/opened-position analysis are missing.
4. AIR completeness has static coverage evidence, not a complete formal proof.
5. The independent implementations are differential test aids, not an
   independent mathematical review.

Route A proof draft: `doc/pqct-v5-route-a-proof-2026-12-31.md` records the
intended AIR/dual-proof/FRI argument and its explicit assumptions. It is a
draft for internal review; it does not change this NO-GO decision by itself.

## Re-evaluation conditions

A later release may set a new mainnet height only after:

- the FRI soundness theorem and its exact parameters are written and reviewed;
- the Fiat-Shamir and ZK assumptions are either proved or explicitly accepted
  as a documented risk decision that is not described as a formal proof;
- the AIR completeness proof is completed;
- the independent verifier's test fixture is checked into a reproducible
  differential test path;
- the new consensus height is published in a release before it is reached.

This is an internal decision; it is not an external audit and not a formal
cryptographic proof.
