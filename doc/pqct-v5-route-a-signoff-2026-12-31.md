# PQCT v5 Route A internal sign-off package (2026-12-31)

Status: **conditional GO recorded by the project owner in this session**. This
is not an external audit and not a formal proof. Mainnet
`nPQCTV5ActivationHeight` is scheduled at 100000 by v2.5.3.

## Evidence package

- `doc/pqct-v5-route-a-proof-2026-12-31.md` — Route A argument draft.
- `doc/pqct-v5-h2-fri-soundness-2026-12-31.md` — FRI parameter arithmetic.
- `doc/pqct-v5-h2-fs-zk-analysis-2026-12-31.md` — Fiat-Shamir and ZK analysis.
- `doc/pqct-v5-h2-closure-2026-12-31.md` — AIR coverage and open items.
- `doc/pqct-v5-h2-go-no-go-2026-12-31.md` — historical decision context.
- `doc/pqct-v5-risk-acceptance-2027-01-01.md` — current authoritative risk
  acceptance.
- `contrib/pqct-v5-reference/air_reference.py` — independent AIR implementation.
- `contrib/pqct-v5-reference/fri_reference.py` — independent FRI verifier.
- `contrib/pqct-v5-reference/stark_reference.py` — independent full STARK
  verifier.
- `src/test/pqct_stark_proof_tests.cpp` — deterministic v5 fixture generator.
- `src/test/pqct_air_tests.cpp` — AIR mutation tests.

## Decisions required

| # | Decision | Current status |
|---|---|---|
| 1 | Accept the FRI list-decoding theorem and instantiate it for this code's exact folding/terminal-layer parameters | Accepted for conditional GO |
| 2 | Accept the random-oracle model for the Fiat-Shamir transcript | Accepted (owner, this session) |
| 3 | Accept the ZK residual risk, or require a simulator proof | Risk accepted (owner, this session) |
| 4 | Accept the AIR completeness argument in the Route A draft | Accepted for conditional GO |
| 5 | Accept the independent AIR/FRI/STARK differential verifiers as evidence | Accepted |
| 6 | Internal cryptography reviewer / owner sign-off | Owner conditional sign-off recorded |
| 7 | New mainnet activation height, if GO | `100000` (implemented in v2.5.3) |

## Outcome

**Conditional GO (Route A)** was selected: items 1-6 are accepted, with the
random-oracle, dual-proof independence and ZK residual-risk assumptions
explicitly recorded. This is an internal risk acceptance, not a formal proof or
external audit. The authoritative decision is
`doc/pqct-v5-risk-acceptance-2027-01-01.md`.

v2.5.3 set `nPQCTV5ActivationHeight` to 100000. No further height change is made
by this record; any future change requires a new reproducible security finding
or explicit consensus decision.
