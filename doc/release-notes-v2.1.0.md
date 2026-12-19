# RCPU Core v2.1.0

## PQ CT v5 Scheme A testnet rehearsal

v2.1.0 is the first release containing the Scheme A PQ CT v5 implementation.
It is a **testnet rehearsal release**; mainnet v5 remains unscheduled.

- Testnet `nPQCTV5ActivationHeight = 40000` (selected 2026-12-19 while the
  testnet tip was 37124; about ten days at five-minute blocks).
- Mainnet `nPQCTV5ActivationHeight = INT_MAX` (not scheduled).
- Mainnet `nPQCTActivationHeight = INT_MAX`; v4 never activates on mainnet.
- Regtest `nPQCTV5ActivationHeight = 600` for local rehearsal.
- Testnet v4 remains at 35000. From testnet height 40000, v4 transactions are
  rejected and v5 transactions are required.

## What v5 changes

- New transaction version 5 (`PQCT_V5_VERSION`).
- The `PQCTSTK5` proof (two independent STARK/FRI instances) is carried in the
  first input's witness; the non-witness `vchPqctProof` field must be empty.
- `PQCTSTK5` targets approximately 128-bit classical soundness through parallel
  repetition; the underlying field remains 64-bit Goldilocks.
- PQCT addresses, commitments and note formats remain unchanged.
- Testnet/regtest v4 outputs can be spent by v5 transactions after activation;
  there is no separate v4-to-v5 address or migration bridge.
- v5 supports transparent withdraw/exit outputs. The transparent amount is
  public, and `withdrawpqct` builds the transaction with a clear warning.
- The withdraw proof reuses the existing AIR by representing a transparent
  output as a zero-blinding public commitment `CommitAmount(amount, 0)`.
- `sendpqct` selects the v5 transaction format when the next block reaches the
  configured v5 height.

## Wallet and RPC

- New `withdrawpqct(address, amount, fee)` for v5 exit to a transparent address.
- `sendpqct` continues to build private transfers and switches to v5 at the v5
  activation height.
- `getpqinfo` reports the v5 transaction-format activation height.
- `getblockchaininfo` reports `PQCTSTK5` when the next block reaches the v5
  activation height.
- v5 transparent outputs must satisfy standard-script and dust checks.

## Testnet upgrade requirement

Every testnet node, miner, mining pool and wallet operator that follows the
testnet must upgrade to v2.1.0 before testnet block 40000. Nodes running v2.0.11
or older do not enforce the new v5 transaction rules and can split from the
upgraded testnet at that height.

No reindex is expected for this upgrade: the UTXO/commitment representation is
unchanged and v4 history remains parseable. Testnet v4 outputs can be spent by
v5 transactions after activation.

## Mainnet compatibility

- Mainnet has no v4 PQ CT activation and no v5 activation in this release.
- Mainnet transparent PQ activation remains at block 40000; legacy CT sunset
  remains at 40000; ECDSA sunset remains at 145120.
- Mainnet requires no reindex and no consensus activation from this release.

## Review status and limitations

- The v5 composition and Scheme A implementation received an **AI-assisted
  internal review**; no human cryptography reviewer performed an independent
  review and no external audit has been completed.
- The target is approximately 128-bit classical security under the internal
  parallel-repetition argument, not a formal proof and not 128-bit quantum
  security.
- The transparent exit amount is public; this is an inherent privacy tradeoff.
- P2P/mempool behavior under sustained proof traffic and target-hardware
  withdraw measurements remain open items.
- The current release does not schedule mainnet v5 activation.
