# RCPU Core v1.6.12

## M-1: direct P2WSH PQ witness binding

`IsPQWitnessSpend()` now checks `SHA256(witness_script)` against the direct
P2WSH prevout program, matching the existing P2SH redeem-script binding.
Previously a direct P2WSH prevout was classified solely from the witness
script template; full `VerifyScript` still enforced the binding, but
`CheckTxInputs` at the ECDSA sunset did not. Regression coverage is in
`tx_verify_tests`.

## M-3: pq-tool signing context

`rcpu-pq-tool sign` and `verify` now default to `RCPU-PQ-MESSAGE-v1`, not the
on-chain `RCPU-PQ-TX-v1` context.

**Behavior change:** to sign a transaction sighash for `OP_CHECKPQCSIG`, pass
`RCPU-PQ-TX-v1` explicitly as the final argument. Leaving it out signs a
message-context digest and will not produce a valid transaction signature.
This prevents a blind signature over an attacker-chosen digest from being
reusable as a transaction signature.

## Included fixes

This release includes v1.6.11 CT sweep safety, CT sunset getbalances warning,
fuzz harness repair, v1.6.10 pq_keyfile/CT zero-change/GUI/genkey fixes and
the v1.6.9 C-1 mempool revalidation fix.

No consensus rule, activation height or CT deadline is changed.
