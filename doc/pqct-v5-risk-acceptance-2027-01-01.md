# PQCT v5 H-2 internal risk acceptance (2027-01-01)

Status: **final internal decision record**. This is internal-only evidence and
risk acceptance. It is **not** an external audit, not a human cryptography
review, and not a formal proof.

This document supersedes the conflicting historical GO/NO-GO statements in the
earlier H-2 working documents. Where those documents still contain historical
NO-GO language, this record is the current decision.

## Decision

1. The mainnet PQ CT v5 activation height remains **100000**.
2. No further activation-height change is made by this record.
3. H-2 is **internally closed via Route A** under the explicit assumptions
   below. This is a conditional internal closure, not an unconditional security
   proof.
4. No external cryptography audit was commissioned. The project owner accepted
   that limitation.
5. The following are not claimed: external audit, formal proof, unconditional
   128-bit security, single-instance 128-bit security, or quantum security.

The earlier no-further-height-change principle means a later change requires a
new, reproducible security finding or a new explicit consensus decision; it is
not a promise that a critical emergency can never be handled.

## Accepted assumptions and residual risk

- Fiat-Shamir is analyzed in the random-oracle model.
- The two v5 proofs are treated as independent for the parallel-repetition
  `2^-64` per-instance / `2^-128` dual target.
- The FRI list-decoding/Johnson analysis is accepted as the recorded Route A
  argument, including the documented need to match the exact folding and
  terminal-layer parameters.
- AIR completeness is accepted on the recorded constraint coverage, mutation
  tests and independent verifier evidence.
- The ZK simulator/mask residual risk is accepted; no complete simulator proof
  is claimed.
- The independent AIR/FRI/STARK Python implementations are differential test
  aids, not a mathematical proof.

The accepted assumptions are those recorded in:

- `doc/pqct-v5-route-a-proof-2026-12-31.md`
- `doc/pqct-v5-h2-fri-soundness-2026-12-31.md`
- `doc/pqct-v5-h2-fs-zk-analysis-2026-12-31.md`
- `doc/pqct-v5-route-a-signoff-2026-12-31.md`

## Separate open items

This risk acceptance does not close the separate audit findings:

- **M-2**: note/ciphertext is not consensus-bound to the output commitment,
  script or asset. This is a real availability/payment-fraud issue and may
  require a protocol-level fix.
- **M-3**: v5 transparent outputs can still target ECDSA-only scripts; this is
  separate from H-2 and must be discussed before the ECDSA sunset.
- **M-5**, R-3 and the other lower-severity items remain tracked separately.
- The 60000 rule still exists in v2.5.1 and earlier binaries. All mainnet nodes,
  miners, pools, exchanges, wallets and bridge operators must upgrade to
  v2.5.3 before 60000. The 100000 height does not remove the 60000 risk.

## Evidence posture

The implementation evidence consists of the C++ tests, independent Python AIR,
FRI and full STARK verifiers, deterministic fixtures, and the accepted Route A
argument. This is the internal evidence package. It must not be described as an
external audit or a formal cryptographic proof.

## Review trigger

Height **90000-2016 (87984)** or **2027-06-30**, whichever is earlier.

Scope: M-2/M-3 status, 128-bit field feasibility, and whether the 100000
acceptance still holds. The review records a decision only; it does not change
the activation height.

## Sign-off

- Accepted by: project owner
- Date: 2027-01-01
- Internal review method: internal review + AI-assisted evidence +
  independent Python differential verifiers. No external audit and no human
  cryptography review.

## Known historical documents still describing 60000

Annotated with a superseded banner (metadata only; no height changes):

- `doc/pqct-v5-scheme-a-design.md`
- `doc/pqct-v5-roadmap.md`
- `doc/pqct-v5-scheme-a-review.md`
- `doc/pqct-build-verification.md`

Intentionally preserved as dated history (not rewritten):

- `doc/pqct-v5-design.md`
- `doc/pqct-v5-internal-review.md`
- `doc/pqct-v5-soundness-analysis.md`
- `doc/pqct-v5-internal-redteam-ai.md`
- `doc/announcement-*.md`
- `doc/release-notes-*.md`
- `doc/audit-*.md`

## Operator note

- v2.5.1 and earlier: v5 at 60000.
- v2.5.2: v5 disabled.
- v2.5.3: v5 at 100000.
- Users must upgrade to v2.5.3 before 60000; users of v2.5.2 must also upgrade
  before 100000.

This record is the single current H-2 risk-acceptance decision.
