# PQCT v5 H-2 go/no-go decision (2026-12-31)

Decision: **conditional internal GO for Route A**, subject to the accepted
random-oracle, dual-proof independence and ZK residual-risk assumptions.
This is not a formal proof or external audit.

Activation height: **100000**, implemented in v2.5.3. Mainnet
`nPQCTV5ActivationHeight` is 100000; testnet v5
remains at 40000 for rehearsal. See
`doc/pqct-v5-h2-conditional-go-2026-12-31.md`.

The current authoritative record is
`doc/pqct-v5-risk-acceptance-2027-01-01.md`. The sections below are retained as
the historical decision context; they do not override that record.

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

## Residual gaps accepted in the internal risk decision

1. The FRI low-degree/Johnson soundness theorem for rate 1/32, 26 queries and
   the terminal constant-layer rule is not formally established.
2. The Fiat-Shamir argument is in the random-oracle model; a standard-model
   argument is open.
3. A formal ZK simulator and mask/opened-position analysis are missing.
4. AIR completeness has static coverage evidence, not a complete formal proof.
5. The independent implementations are differential test aids, not an
   independent mathematical review.

Route A proof draft: `doc/pqct-v5-route-a-proof-2026-12-31.md` records the
intended AIR/dual-proof/FRI argument and its explicit assumptions. It is part
of the accepted internal evidence; the final decision is the risk-acceptance
record above.

## Future changes

No further height change is made by this record. A later change requires a new,
reproducible security finding or an explicit new consensus decision and a
release that publishes the new height before it is reached.

This is an internal decision; it is not an external audit and not a formal
cryptographic proof.
