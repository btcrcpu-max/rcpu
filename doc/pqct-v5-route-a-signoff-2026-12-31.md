# PQCT v5 Route A internal sign-off package (2026-12-31)

Status: **conditional GO recorded by the project owner in this session**. This
is not an external audit and not a formal proof. Mainnet
`nPQCTV5ActivationHeight` remains `INT_MAX` until a release sets a new height.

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
| 1 | Accept the FRI list-decoding theorem and instantiate it for this code's exact folding/terminal-layer parameters | Accepted for conditional GO |
| 2 | Accept the random-oracle model for the Fiat-Shamir transcript | Accepted (owner, this session) |
| 3 | Accept the ZK residual risk, or require a simulator proof | Risk accepted (owner, this session) |
| 4 | Accept the AIR completeness argument in the Route A draft | Accepted for conditional GO |
| 5 | Accept the independent AIR/FRI/STARK differential verifiers as evidence | Accepted |
| 6 | Internal cryptography reviewer / owner sign-off | Owner conditional sign-off recorded |
| 7 | New mainnet activation height, if GO | Proposed: `100000` (not written to consensus yet) |

## Possible outcomes

- **Conditional GO (Route A)**: items 1-6 signed, with the random-oracle and
  dual-proof independence assumptions explicitly recorded. This is still an
  internal risk acceptance, not a formal proof or external audit.
- **NO-GO**: keep mainnet v5 disabled until the FRI/FS/ZK analysis is
  strengthened or a different proof system is selected.

Conditional GO does not by itself change `nPQCTV5ActivationHeight`. A separate
release must set the new height and all node operators must upgrade before it
is reached.
