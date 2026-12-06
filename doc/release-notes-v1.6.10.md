# RCPU Core v1.6.10

## High: pq_keyfile heap overflow

`DeriveKeys()` computed PBKDF2-HMAC-SHA512 output blocks 1 and 2 into a
64-byte buffer. With SHA-512's hLen=64, a 64-byte key is exactly block 1, so
the second copy wrote 64 bytes past the end of the buffer on every PQ
key-file read and write.

v1.6.10 computes only block 1. The AES/MAC key material is unchanged, so
existing v1.6.9 and older key files still decrypt. The regression is covered
by `pq_keyfile_tests`.

## High: transparent inputs paying one confidential recipient

An explicit-only wallet doing `sendall` to an `rcpux1...` address, or an exact
payment with no change, could produce a single confidential output with
all-zero input blinds. `BlindTransaction()` correctly rejected it with
"Confidential transaction blinding failed". The wallet now adds the
zero-value confidential balancing change for this case as well.

## Medium: GUI plaintext amounts in encrypted wallets

The Qt send path wrote `vout_amount_*` into the unencrypted `mapValue` even
when the wallet was encrypted. v1.6.10 follows the RPC behavior and skips
those amounts for encrypted wallets.

## Behavior change: genkey/rekey never overwrite a key file

`rcpu-pq-tool genkey` and `rekey --out` now refuse to write if the target
already exists. Move the old file away first. Overwriting was never done
automatically because a typo in `--keyfile` could destroy the only copy of a
funded key. This is documented in `doc/pq-migration-runbook.md`.

## Verification

- `./src/test/test_bitcoin --run_test=pq_keyfile_tests` passes locally.
- `wallet_confidential.py` 7f2 covers transparent-only `sendall` to a
  confidential address.
- No consensus rule, CT sunset height or activation height is changed.

This release includes the v1.6.9 C-1 mempool revalidation fix. All nodes,
pools and miners must still upgrade before block 40000 and migrate CT balances
to transparent `rcpu1...` addresses before the sunset.
