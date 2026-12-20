# Review response: RCPU Core full audit (2026-12-20)

Audit target: `85217df` (v2.2.1 main). This is a project review of the
AI-assisted read-only audit report, not an independent audit.

## Accepted and actionable

- **H-2** is valid and urgent. `sweepct` used the wallet-wide confidential
  balance while preselecting only confirmed, unlocked confidential outputs;
  locked, unconfirmed or PQCT outputs could therefore make migration fail.
  Fixed in v2.2.2 by summing only the selected legacy-CT inputs and rejecting
  PQCT/non-legacy commitments from the sweep.
- **M-3** is addressed by refusing to broadcast a `sweepct` transaction that
  would leave positive confidential change. A zero-value confidential
  balancing output can still be required by the v3 Pedersen tally; it is not a
  residual asset.
- **M-4** is fixed by rejecting non-positive/out-of-range `fee_rate`.
- **M-5** is fixed by using the connected chain tip for wallet sunset gates.
- The v2.2.2 functional regression test covers locked and unconfirmed CT
  outputs during `sweepct`.
- **R-1/R-2** (from the updated audit): v2.2.3 refused to sweep when any
  confirmed, unlocked legacy-CT output could not be spent or unblinded. The
  next audit correctly showed this is a denial-of-service vector (one dust
  output can block everything). v2.2.4 therefore skips such outputs by default
  and reports them in `skipped_unreadable` / `skipped_unreadable_outpoints`;
  `skip_unreadable=false` retains the fail-closed behavior.
- **P0-2** is addressed by adding a 1000-sat transparent CPFP anchor output to
  the sending wallet; RBF remains disabled, but a stuck sweep can now be
  fee-bumped by a child transaction.
- **P1-1** is addressed: v5 transparent outputs now obey the post-PQ
  P2PK/P2TR legacy-output ban.
- **P2-1** is partially addressed: `sweepct` reports `skipped_unconfirmed` and
  `skipped_locked` counts in its result.

## Corrected / qualified

- **H-1**: the 2^-64 statement is the per-instance Goldilocks/FRI bound. v5
  uses two independent instances, so the documented target is approximately
  128-bit classical parallel repetition, not a formal proof and not 128-bit
  quantum security. The project does not claim an external audit; external
  review is not a hard requirement under the current project decision.
- **H-3/H-4**: these are valid design/economic and API-structure concerns, not
  confirmed consensus exploits. They remain risk-register items for later
  design work.
- **H-5**: the release-workflow gaps are valid and remain supply-chain
  hardening items; they do not change consensus.
- **M-1/M-2/M-6-M-10 and L-1-L-8** were reviewed as defense-in-depth or
  design-tradeoff items. They are not claimed as fixed in v2.2.2.

## Scope

v2.2.2/v2.2.3 are wallet patches. v2.2.4 adds the v5 transparent-output
high-risk ban (consensus rule, before v5 activation) plus wallet migration
hardening. No v5 wire format or activation height changes. Mainnet CT sunset
remains 40000 and the wallet migration cutoff remains 38560.
