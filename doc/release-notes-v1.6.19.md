# RCPU Core v1.6.19

## PQ verification DoS policy (M-2)

A standard transaction may now contain at most **8 wallet-custodied PQ
inputs**. `CheckInputScripts` runs one ML-DSA-65 verification per PQ input;
without a cap a peer could submit a transaction with hundreds of PQ inputs and
burn mempool CPU. This is **relay policy only**, not a consensus rule, so no
fork or activation height is required.

`feature_pq_input_limit.py` funds nine PQ outputs and verifies that a
transaction spending all nine is rejected with `too-many-pq-inputs`.

## PQ PSBT signing

`CWallet::FillPSBT` now signs wallet-custodied PQ P2WSH inputs that the
ScriptPubKeyMan loop cannot handle. It accepts either `witness_utxo` or
`non_witness_utxo`, sets `final_script_witness`, and feeds the existing
completion check. `wallet_pq_psbt.py` creates a funded PSBT, signs it with
`walletprocesspsbt`, finalizes it, and broadcasts the result.

## Keyfile secret cleanup

`PQKeyFile` now cleanses its `seckey` in its destructor, reducing the lifetime
of decrypted PQ key material after reading a key file. The existing PBKDF2
overflow fix, 0600 permission check, and genkey/rekey overwrite refusal remain
in place.

This release includes v1.6.18 CT migration refresh and all earlier CT/PQ fixes.
No consensus rule or activation height is changed.
