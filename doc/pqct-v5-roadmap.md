# PQ CT v5 roadmap

> Superseded: mainnet v5 activation height is 100000. Testnet 40000 / regtest 600 unchanged.
> See doc/pqct-v5-risk-acceptance-2027-01-01.md.

Status: **testnet rehearsal scheduled at 40000; mainnet v5 scheduled at 60000;
shipped in v2.1.0 (testnet) and v2.2.0 (mainnet schedule); red-team hardening in
v2.2.1**. Regtest rehearsal is at height 600. This roadmap records the current
internal-audit route and the remaining work.

## Current review route

- **Route:** AI-assisted internal soundness/ZK review of parallel repetition,
  FRI parameters, domain separation, masking and zero knowledge, followed by
  project risk acceptance.
- No human cryptography reviewer has independently reviewed the composition.
- External cryptography review was replaced by the project-owner internal-audit
  route on 2026-12-19 and is not a requirement. The project does not claim an
  external audit.
- Public wording must say "AI-assisted internal audit", not a human review or
  independent audit.

## Stages

1. **Proof format and transaction implementation** — done as transaction
   version 5 with witness-carried `PQCTSTK5` (two independent STARK/FRI
   instances) and transparent withdraw/exit support.
2. **Regtest activation rehearsal** — done at height 600; `wallet_pqct_v5.py`
   exercises v5 proof creation, private transfer, withdraw and confirmation.
3. **AI-assisted internal audit** — completed and recorded in
   [pqct-v5-internal-review.md](pqct-v5-internal-review.md) and
   [pqct-v5-soundness-analysis.md](pqct-v5-soundness-analysis.md); no human
   cryptography reviewer performed an independent review. Project owner
   accepted the internal-audit route and the residual formal-proof gaps on
   2026-12-19. External review is not a gate.
4. **Cost and DoS measurement** — development and S1 target-host samples are
   in [pqct-v5-cost.md](pqct-v5-cost.md) and
   [pqct-v5-target-hardware.md](pqct-v5-target-hardware.md). The Scheme A
   witness candidate measured about 660k–668k weight for a private-transfer
   transaction, so a 4M block can hold about 5–6 v5 transactions. The
   withdraw/exit path is implemented in the Scheme A branch; P2P/mempool
   concurrent-load measurements remain open.
5. **Testnet activation rehearsal** — testnet height **40000** selected on
   2026-12-19 while the testnet tip was 37124 (5-minute blocks, about ten days);
   requires a release and testnet node/wallet coordination.
6. **Mainnet activation** — mainnet height **60000** selected on 2026-12-19;
   requires v2.2.0/v2.2.1 rollout and upgraded node/miner/wallet coordination
   before that height.

## Future improvement item

Independent external cryptography review of the final v5 composition and FRI/ZK
analysis remains optional. It is recommended for high-assurance users but is
not a prerequisite under the project-owner internal-audit decision.

## Do not claim

Do not claim "independently audited", "formally proved 128-bit", or "quantum
128-bit" until the corresponding evidence exists. The v5 target is
approximately 128-bit under an internal parallel-repetition argument; the
underlying field is still 64-bit Goldilocks.
