# RCPU Core v2.0.11

## Mainnet PQ CT v4 activation disabled

v2.0.11 keeps the transparent post-quantum path on schedule but does not
activate the 64-bit PQ CT v4 proof system on mainnet.

- Mainnet `nPQCTActivationHeight` is now `INT_MAX` (not scheduled).
- Mainnet `nPQActivationHeight` remains `40000` for ML-DSA-65 transparent PQ.
- Mainnet `nCTSunsetHeight` remains `40000` for legacy CT retirement.
- Mainnet `nECDSASunsetHeight` remains `145120`.
- Testnet and regtest keep their existing PQ CT activation heights so their
  history and PQ CT test coverage remain intact.

This decision follows the 2026-12-17 review: the current v4 STARK/FRI
construction is based on the 64-bit Goldilocks field, and its algebraic
soundness target is approximately `2^-64`, not `2^-128`. The project accepts
that limitation for the existing v4 research/test implementation but does not
deploy it as the mainnet privacy system. A future 128-bit v5 proof system
requires new field/NTT/Poseidon2/STARK-FRI work, formal analysis, external
cryptography review, cost measurements, and its own consensus activation. v5
is not implemented or scheduled by this release.

## What changes

- `chainparams.cpp`: mainnet `nPQCTActivationHeight = INT_MAX`; the transparent
  PQ and CT sunset heights are unchanged.
- Wallet RPCs:
  - `getpqctaddress`, `depositpqct`, and `sendpqct` fail on mainnet with
    "PQ CT is not scheduled on this chain".
  - `getpqinfo` still reports the numeric activation height; `INT_MAX` means
    not scheduled.
  - `depositpqct` now checks activation before constructing a deposit.
- Tests:
  - the mainnet schedule unit test asserts that PQ CT v4 is not scheduled;
  - testnet/regtest PQ CT functional coverage is retained.

## Upgrade requirement

v2.0.10 and earlier still activate PQ CT v4 at block 40000. Every node, miner,
mining pool, and wallet operator must upgrade to v2.0.11 before block 40000.

Mainnet has no v4 PQ CT UTXOs before activation, so no reindex is required. If
a legacy node remains online at/after 40000 and a v4 transaction appears, the
legacy node can accept a v4 transaction that v2.0.11 rejects, producing a chain
split. Upgraded nodes remain on the same transparent-PQ chain as long as no v4
transaction is mined; the upgrade is still mandatory before the height.

## v4 funds and v5

v4 was never activated on mainnet, so there are no mainnet v4 funds or v4
UTXOs to migrate. The current v4 code remains in the tree for testnet/regtest
and research. The v4 privacy pool is one-way: there is no v4-to-transparent
withdrawal path. No v4-to-v5 or v4-to-transparent migration path is provided by
v2.0.11; any future migration design would be a separate consensus upgrade.

## Compatibility

- No reindex is required on mainnet.
- Transparent ML-DSA-65 activation remains at block 40000.
- Legacy CT sunset remains at block 40000; the wallet stop height remains
  38560.
- ECDSA sunset remains at block 145120.
- Testnet and regtest PQ CT activation heights are unchanged.
