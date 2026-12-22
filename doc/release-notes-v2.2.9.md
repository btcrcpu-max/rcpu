# RCPU Core v2.2.9

## PQCT wallet activation and P2TR/P2PK policy fixes

v2.2.9 is a wallet/policy patch on top of v2.2.8. No consensus rule, proof
format or activation height changes.

### Fixes

- **H-01**: PQCT wallet RPCs now use the earlier of the v4 and v5 activation
  heights. On mainnet, `getpqctaddress`, `depositpqct` and `sendpqct` will no
  longer stay permanently disabled after v5 activates at 60000.
- **H-02**: after PQ activation, the wallet rejects P2TR and P2PK recipient or
  custom-change outputs, and switches an implicit P2TR change type to a
  SegWit/Bech32 change type. `getblocktemplate` now warns when a coinbase
  payout is P2TR/P2PK at or after PQ activation.
- **M-01**: `withdrawpqct` rejects P2TR/P2PK destinations with an explicit
  error instead of building a transaction that consensus will reject.
- **L-03**: `getpqinfo` reports `pqct_activated` from the effective (v4-or-v5)
  activation height.

### Not changed

- CT wallet cutoff 38560 and consensus sunset 40000 are unchanged.
- v5 activation remains 60000 on mainnet and 40000 on testnet.
- v5 proof format/versioning (audit M-03) is unchanged; all nodes must upgrade
  before the relevant activation height.
- FRI mask/l_root grinding and the formal v5 soundness review remain open.
