# PQCT v5 Route A conditional GO and activation-height proposal (2026-12-31)

Status: **conditional internal GO**, not a formal proof, not an external audit.
`nPQCTV5ActivationHeight` is set to `100000` in v2.5.3. The current
authoritative record is `doc/pqct-v5-risk-acceptance-2027-01-01.md`.

## Decision

The project owner accepted:

- the random-oracle model for the Fiat-Shamir transcript;
- the two-instance dual-proof independence/parallel-repetition target;
- the residual ZK risk;
- the Route A proof draft, FRI list-decoding instantiation and AIR completeness
  argument as the internal evidence package;
- the independent AIR/FRI/STARK verifier results as differential evidence.

This is a conditional internal closure of H-2. It is not a claim of a formal
proof, external audit, or unconditional 128-bit theorem.

## Proposed activation height

The proposed mainnet activation height is **100000**.

Reasons:

- 60000 is too close for a new release, node upgrade, and a full rehearsal
  while the old v2.5.1 schedule still exists;
- 90000 is already the transparent PQ multisig activation; avoiding two
  consensus changes at the same height is safer;
- 100000 leaves a later, separately announced v5 window;
- the last ECDSA-spendable height remains 145119, so the bridge migration
  deadline is unchanged.

This height is implemented in v2.5.3. It was a proposal in the earlier conditional-GO record and became a consensus value only with that release.

## Operators must upgrade before 60000

- v2.5.1 and earlier still activate v5 at 60000;
- v2.5.2 sets v5 to `INT_MAX`;
- a future v2.5.3 with a 100000 activation must be installed before 60000 to
  avoid a chain split with old v2.5.1 nodes.

Mainnet v5 must remain inactive until the new release is published and the
upgrade is confirmed.

## Remaining implementation actions

1. Publish a release that sets `nPQCTV5ActivationHeight = 100000`.
2. Repeat the full testnet rehearsal and independent fixture verification for
   that release.
3. Announce the height and require all nodes, miners, pools, exchanges, wallets
   and bridge operators to upgrade before it.
4. Continue to keep PQ multisig (90000) and ECDSA sunset (145120) schedules
   separate from this privacy activation.
