# RCPU Core v2.2.9 — PQCT wallet and P2TR/P2PK policy fixes

v2.2.9 fixes wallet-side activation and output-type checks identified by the
2026-12-22 v2.2.8 audit. Consensus rules and activation heights are unchanged.

- PQCT wallet RPCs use the effective v4/v5 activation height; mainnet
  `getpqctaddress`, `depositpqct` and `sendpqct` no longer remain locked after
  v5 activates at 60000.
- After PQ activation, P2TR/P2PK recipients, custom change and implicit P2TR
  change are rejected or mapped to Bech32; `getblocktemplate` warns on
  P2TR/P2PK coinbase payouts.
- `withdrawpqct` rejects P2TR/P2PK destinations immediately.
- `getpqinfo` reports effective PQCT activation.

CT wallet cutoff remains 38560; CT sunset remains 40000. All nodes must upgrade
before the relevant activation height. This is an AI-assisted internal review,
not an external audit.
