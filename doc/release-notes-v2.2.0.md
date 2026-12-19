# RCPU Core v2.2.0

## Mainnet PQ CT v5 activation at 60000

v2.2.0 schedules the PQ CT v5 Scheme A transaction format on mainnet at height
**60000** (selected 2026-12-19). The public schedule is **planned no earlier
than 60000**; a go/no-go review will be performed at height 60000 - 2016. If
the testnet rehearsal requires a wire-format change or the go/no-go review
fails, the mainnet height will be re-scheduled in a later release and all
operators must upgrade again. The testnet v5 rehearsal height remains
**40000**; regtest remains **600**.

- Mainnet `nPQCTV5ActivationHeight = 60000`.
- Testnet `nPQCTV5ActivationHeight = 40000`.
- Mainnet `nPQCTActivationHeight` remains `INT_MAX`; the v4 transaction family
  never activates on mainnet.
- Mainnet transparent ML-DSA-65 activation remains at 40000, legacy CT sunset at
  40000, and ECDSA sunset at 145120.
- From the v5 height, v5 transactions use transaction version 5 and require
  `PQCTSTK5` in the first input witness; v4 transactions are rejected.

## Review route

- The project owner replaced the external cryptography audit requirement with an
  **AI-assisted internal audit** route.
- The internal soundness/ZK review is recorded in
  [pqct-v5-soundness-analysis.md](pqct-v5-soundness-analysis.md) and
  [pqct-v5-internal-review.md](pqct-v5-internal-review.md). It is a
  constructive parallel-repetition argument plus an internal adversarial review;
  the underlying v5 target is approximately 128-bit **classical**, not 128-bit
  quantum security.
- This is not a human cryptography review, not an independent third-party
  review and not a formally proved system. The formal FRI low-degree/Johnson
  proof, standard-model Fiat-Shamir proof, formal ZK simulator and
  quantum-security analysis remain formally open; the project owner accepted
  those residual risks when scheduling mainnet v5.
- Treat v5 as an experimental privacy feature under observation; no independent
  external audit was performed and none is required by this release's review
  decision.

## Included v5 changes

- Transaction version 5 with witness-carried dual STARK/FRI proof.
- Private PQCT transfer and transparent withdraw/exit support.
- `withdrawpqct` wallet/RPC.
- Standard-script and dust policy checks for v5 transparent outputs.
- Regtest migration test for spending a v4 confidential note with a v5
  transaction.
- Regtest block-capacity test for six v5 private transfers plus coinbase.
- Mainnet v4 remains disabled; mainnet v5 is scheduled at 60000.

## Upgrade requirement

Every mainnet node, miner, mining pool, exchange and wallet operator must upgrade
to v2.2.0 before mainnet height 60000. v2.1.0 and earlier do not enforce the
mainnet v5 transaction rules at 60000 and can split from upgraded nodes at that
height.

No mainnet reindex is expected for this upgrade: the UTXO/commitment
representation is unchanged and v4 history remains parseable. Testnet v5
activation remains at 40000; nodes following testnet must already be on a
release containing the testnet v5 rules before that height.
