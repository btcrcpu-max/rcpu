# RCPU Core v2.5.2 - mainnet PQ CT v5 deferred

Mainnet PQ CT v5 is no longer scheduled at 60000; `nPQCTV5ActivationHeight` is
`INT_MAX`. The 2026-12-31 audit review left the H-2 cryptographic gate open.
Testnet v5 remains at 40000. This is a consensus schedule change: every
mainnet node, miner, pool and service must upgrade before 60000. Nodes running
v2.5.1 or older still activate v5 at that height.