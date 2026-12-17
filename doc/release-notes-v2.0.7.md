# RCPU Core v2.0.7

## FRI terminal-layer soundness fix

The H-2 review found that FRI stopped folding at `log2(degree_bound)`, leaving a
terminal layer larger than one value while the verifier only constrained the
queried positions. v2.0.7 fixes this:

- `FriProof` now contains a commitment to the terminal layer and its values.
- The prover commits and absorbs that terminal root before generating queries.
- The verifier recomputes the terminal root, requires every terminal value to
  be constant, and then checks the queried folding chain against that value.
- The proof serialization is now `PQCTSTK4`. The current test fixture proof is
  **314,012 bytes**. Old `PQCTSTK3` proofs are not accepted by the new verifier.

## Security target and open risks

- The accepted security target is approximately **64-bit**; the single
  Goldilocks batching/lincomb challenge caps the algebraic soundness term at
  about `2^-64`. This release does not claim 128-bit security.
- **H-1** (proof cost/economics and the byte-based P2P throttle) remains open.
- **H-2** remains open as a formal FRI soundness/ZK analysis gap; the terminal
  layer defect is fixed, but the remaining arguments are not a formal proof.

## Activation and compatibility

Mainnet/testnet/regtest activation heights are unchanged (mainnet 40000,
testnet 35000, regtest 500). The proof format changed, so every node and miner
must upgrade before mainnet activation. No UTXO, transaction envelope, STARK
statement, or wallet database format changed; no reindex is required.
