# PQ CT v5 roadmap

Status: **candidate, unscheduled on mainnet/testnet**. Regtest rehearsal is at
height 600. This roadmap records the current AI-assisted internal review route
and the remaining work; it is not an activation announcement.

## Current review route

- **Route:** AI-assisted internal review of parallel repetition, FRI parameters,
  domain separation, masking and zero knowledge, followed by project risk
  acceptance.
- No human cryptography reviewer has independently reviewed the composition.
- Independent external cryptography review remains an open improvement item.
  The project does not claim an external audit.
- Public wording must say "AI-assisted internal review", not a human review or
  independent audit.

## Stages

1. **Proof format and validation implementation** — done as an unscheduled
   candidate (`PQCTSTK5`, two independent STARK/FRI instances).
2. **Regtest activation rehearsal** — done at height 600; `wallet_pqct_v5.py`
   exercises v5 proof creation, broadcast, confirmation and receive.
3. **AI-assisted internal review** — completed and recorded in
   [pqct-v5-internal-review.md](pqct-v5-internal-review.md); no human
   cryptography reviewer performed an independent review. Project owner
   accepted the AI-assisted route through chat authorization. External review
   is not a gate.
4. **Cost and DoS measurement** — development and S1 target-host samples are
   in [pqct-v5-cost.md](pqct-v5-cost.md) and
   [pqct-v5-target-hardware.md](pqct-v5-target-hardware.md). The Scheme A
   witness candidate measured about 660k–668k weight for a private-transfer
   transaction, so a 4M block can hold about 5–6 v5 transactions. The
   withdraw/exit path is implemented in the Scheme A branch; P2P/mempool
   concurrent-load measurements remain open.
5. **Testnet activation rehearsal** — after the review and measurement work;
   requires a separately chosen testnet height.
6. **Mainnet activation** — unscheduled; requires a new consensus release,
   upgraded node/miner/wallet coordination and an explicit activation height.

## Open improvement item

Independent external cryptography review of the final v5 composition and FRI/ZK
analysis. It is recommended for high-assurance users but is not a prerequisite
for the current internal-review decision.

## Do not claim

Do not claim "independently audited", "formally proved 128-bit", or "quantum
128-bit" until the corresponding evidence exists. The v5 target is
approximately 128-bit under an internal parallel-repetition argument; the
underlying field is still 64-bit Goldilocks.
