# PQ CT v5 Scheme A implementation review

> Superseded: mainnet v5 activation height is 100000. Testnet 40000 / regtest 600 unchanged.
> See doc/pqct-v5-risk-acceptance-2027-01-01.md.

Status: **AI-assisted internal audit completed, 2026-12-19**. This is not an
independent audit or a human cryptography review. Testnet is scheduled at
40000; mainnet v5 is scheduled at 60000. The testnet rehearsal does not satisfy
the formal soundness/ZK proof condition; the project owner accepted the
internal-audit route and residual formal-proof gaps when scheduling mainnet v5.

## Implemented

- transaction version 5 (`PQCT_V5_VERSION`);
- `PQCTSTK5` dual STARK/FRI proof carried in the first input's witness;
- base `vchPqctProof` rejected for v5;
- v4 history remains parseable and v4 is rejected after the v5 activation
  height;
- v5 private transfer and transparent withdraw/exit shapes;
- transparent outputs represented as zero-blinding public commitments in the
  existing AIR, with explicit output amounts reconstructed by the verifier;
- `withdrawpqct` wallet/RPC construction;
- standard-script and dust policy checks for v5 transparent outputs;
- `nPQCTV5ActivationHeight` gating, with mainnet scheduled at 60000, testnet
  rehearsal at 40000, and regtest rehearsal at 600.

## Evidence

- `wallet_pqct_v5.py` passes through deposit, v5 private transfer, and
  withdraw/exit; it asserts version 5 and the three-item first-input witness.
- `wallet_pqct_v5_migration.py` creates a v4 confidential note before height
  600 and spends it with a v5 transaction after activation.
- `wallet_pqct_v5_block_capacity.py` confirms six v5 private transfers plus
  coinbase fit in one regtest block.
- `wallet_pqct_spend.py` (v4 history) passes.
- 49 relevant PQCT and `tx_verify` unit tests pass, including the zero-blinding
  withdrawal AIR test.
- Regtest measured about 660k–668k weight for v5 private transfer and about
  651k–656k for a withdraw transaction, giving about 5–6 transfers per 4M block.

## Residual findings

1. **Public exit amounts.** The transparent withdraw amount and script are
   public; this is inherent to exiting the privacy pool and is documented in
   the RPC help.
2. **No new AIR was required.** The exit proof reuses the current AIR by using a
   zero-blinding public output commitment. The amount is bound through the
   output commitment/statement and the script through the transaction context
   and proof transcript. Any future requirement for stronger output-type
   binding should be evaluated as a separate circuit review.
3. **Sustained-load and target-hardware withdraw measurements are not
   complete.** CPU/memory samples came from the proof test and regtest; P2P
   token-bucket and mempool behavior under concurrent proof traffic remains
   open.
4. **The standalone prototype `PQCTTX02` codec now encodes the transparent
   marker/amount for v5 outputs.** Old v4 streams retain their previous layout;
   v5 streams append the marker/amount per output.
5. **Explorer/GUI and full node/operator documentation are not part of this
   review.**

## Activation position

Mainnet v4 remains disabled; mainnet v5 is scheduled at 60000. Testnet v5 is
scheduled at 40000, and the regtest v5 rehearsal remains fixed at 600. The
project owner accepted the internal-audit route and residual formal-proof gaps
when scheduling mainnet; a release containing the mainnet height and node
upgrade coordination are still required.
