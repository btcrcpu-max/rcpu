# RCPU Core v2.5.4

Maintenance release. There is **no consensus change**, no activation-height
change, no transaction-format change, no address-format change and no proof
format change. Mainnet PQ CT v5 remains scheduled at **100000**.

This record is still a conditional internal risk acceptance for v5, not a
formal proof or an external cryptography audit.

## Wallet and RPC fixes

- `withdrawpqct` now rejects PKHash and WitnessV0KeyHash destinations once the
  next block reaches the ECDSA sunset height; P2TR/P2PK were already rejected.
  P2SH/P2WSH remain deliberately ambiguous because their script cannot be
  determined from the output type alone.
- `getblockchaininfo.pqct_proof_format` now reports `"none"` when no PQCT proof
  format is active yet. It reports `"PQCTSTK4"` only after v4 activation and
  `"PQCTSTK5"` after v5 activation.
- `getpqinfo.pqct_v5_activated` now uses the next-block height, matching the
  wallet's transaction-building path; `getpqinfo.pqct_v5_scheduled` was added.
- README activation descriptions were corrected to the current 100000/40000/600
  schedule.

## Compatibility and upgrade notes

- v2.5.3 and v2.5.4 have identical consensus rules. They do not create a new
  fork between each other.
- Nodes running v2.5.1 or earlier still activate v5 at 60000 and must upgrade
  before that height. v2.5.2 nodes must upgrade before 100000.
- PQ multisig remains scheduled at 90000; ECDSA sunset remains 145120.
- M-2 and the consensus-side M-3 guard are not changed by this release; they
  remain separate decisions.
