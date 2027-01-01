# PQCT v5 Route A Fiat-Shamir and ZK analysis (2026-12-31)

Status: **internal analysis draft**, not a formal proof, not an external audit.
Mainnet v5 is scheduled at 100000 by v2.5.3.

This note addresses the two remaining non-AIR parts of the Route A closure:
the Fiat-Shamir transcript and the zero-knowledge masking argument.

## 1. Fiat-Shamir transcript

The current proof uses a SHA-256-backed transcript (`src/pqct/transcript.cpp`)
with:

- domain-separated protocol and transcript domains;
- length-prefixed absorption;
- deterministic labeled squeeze counters;
- separate outer STARK and FRI domains for the two v5 instances;
- an outer statement/context/trace-root binding in v5.

The standard-model Fiat-Shamir theorem is not established. The argument used by
the project is in the random-oracle model: the transcript hash is treated as a
random oracle and the prover is assumed unable to predict future challenges
before committing.

### Route A decision point

Route A can be closed internally only if the owner accepts the random-oracle
model for this transcript. If a standard-model proof is required, Route A is
not currently sufficient; that is a research-level proof obligation.

## 2. Zero knowledge

The masking layer uses:

- independent mask seeds for the two v5 instances;
- a mask polynomial of degree 128 that vanishes on the trace domain;
- a quotient randomizer;
- 26 FRI queries opening two trace rows each (52 rows).

The implementation facts are not a formal zero-knowledge proof. What remains
is a simulator argument showing that the verifier's view (roots, mask-selected
openings, FRI openings and final layer) can be simulated without the witness,
with a distribution close to the real proof.

The design's degree budget is at least not obviously below the number of
opened trace rows: `128 > 2 * 26`. This is a necessary parameter check, not a
simulator proof. Recovery of the witness from 52 opened rows and the public
roots also needs a formal argument; the opened positions are challenged, not
chosen after the fact.

### Route A decision point

Either:

1. complete a simulator proof, including mask degree, opened-position
   distribution and transcript coupling; or
2. record an explicit internal risk acceptance for the ZK gap, which must not
   be described as a formal proof.

## 3. Recommended Route A outcome

The implementation, independent reference verifiers, AIR coverage, FRI
parameter arithmetic and dual-proof composition are ready for an internal
Route A sign-off **conditional on**:

- accepting the random-oracle model;
- accepting the dual-proof independence/parallel-repetition target;
- accepting the FRI list-decoding theorem instantiation;
- explicitly accepting the residual ZK gap or completing the simulator proof;
- an internal cryptography reviewer or owner signature.

The project owner accepted those conditions in the internal risk-acceptance
record `doc/pqct-v5-risk-acceptance-2027-01-01.md`. This is a conditional
internal decision, not a formal proof or external audit; the accepted mainnet
height is 100000.
