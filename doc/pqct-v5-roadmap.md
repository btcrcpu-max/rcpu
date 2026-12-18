# PQ CT v5 roadmap

Status: **candidate, unscheduled on mainnet/testnet**. Regtest rehearsal is at
height 600. This roadmap records the current internal-review gate and the
remaining work; it is not an activation announcement.

## Current review gate

- **Gate:** internal cryptography review of parallel repetition, FRI
  parameters, domain separation, masking and zero knowledge, followed by
  project risk acceptance.
- **Not a gate:** independent external cryptography review. It remains an open
  improvement item. The project does not claim an external audit.
- Public wording must distinguish "internal review" from "independent audit".

## Stages

1. **Proof format and validation implementation** — done as an unscheduled
   candidate (`PQCTSTK5`, two independent STARK/FRI instances).
2. **Regtest activation rehearsal** — done at height 600; `wallet_pqct_v5.py`
   exercises v5 proof creation, broadcast, confirmation and receive.
3. **Internal cryptography review** — draft record prepared in
   [pqct-v5-internal-review.md](pqct-v5-internal-review.md); a separate
   internal reviewer and the project owner must sign it before this gate is
   complete. External review is not a gate.
4. **Cost and DoS measurement** — single-host sample is in
   [pqct-v5-cost.md](pqct-v5-cost.md); target-hardware CPU, memory, P2P,
   mempool and block-weight measurements remain open.
5. **Testnet activation rehearsal** — after the internal-review gate and
   measurement work; requires a separately chosen testnet height.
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
