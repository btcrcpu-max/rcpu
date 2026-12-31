# PQCT v5 Route A internal sign-off package (2026-12-31)

Status: **pending internal decisions**. This is not an external audit and not
a formal proof. Mainnet `nPQCTV5ActivationHeight` remains `INT_MAX` until this
package is signed and a new height is chosen.

## Evidence package

- `doc/pqct-v5-route-a-proof-2026-12-31.md` — Route A argument draft.
- `doc/pqct-v5-h2-fri-soundness-2026-12-31.md` — FRI parameter arithmetic.
- `doc/pqct-v5-h2-fs-zk-analysis-2026-12-31.md` — Fiat-Shamir and ZK analysis.
- `doc/pqct-v5-h2-closure-2026-12-31.md` — AIR coverage and open items.
- `doc/pqct-v5-h2-go-no-go-2026-12-31.md` — current NO-GO decision.
- `contrib/pqct-v5-reference/air_reference.py` — independent AIR implementation.
- `contrib/pqct-v5-reference/fri_reference.py` — independent FRI verifier.
- `contrib/pqct-v5-reference/stark_reference.py` — independent full STARK
  verifier.
- `src/test/pqct_stark_proof_tests.cpp` — deterministic v5 fixture generator.
- `src/test/pqct_air_tests.cpp` — AIR mutation tests.

## Decisions required

| # | Decision | Current status |
|---|---|---|
| 1 | Accept the FRI list-decoding theorem and instantiate it for this code's exact folding/terminal-layer parameters | Pending |
| 2 | Accept the random-oracle model for the Fiat-Shamir transcript | Pending |
| 3 | Accept the ZK residual risk, or require a simulator proof | Pending |
| 4 | Accept the AIR completeness argument in the Route A draft | Pending |
| 5 | Accept the independent AIR/FRI/STARK differential verifiers as evidence | Pending |
| 6 | Internal cryptography reviewer / owner sign-off | Pending |
| 7 | New mainnet activation height, if GO | Pending |

## Possible outcomes

- **Conditional GO (Route A)**: items 1-6 signed, with the random-oracle and
  dual-proof independence assumptions explicitly recorded. This is still an
  internal risk acceptance, not a formal proof or external audit.
- **NO-GO**: keep mainnet v5 disabled until the FRI/FS/ZK analysis is
  strengthened or a different proof system is selected.

No activation height should be written before outcome 6 is signed.
