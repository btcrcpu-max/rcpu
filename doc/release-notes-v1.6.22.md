# RCPU Core v1.6.22

## dumpwallet symlink hardening

`dumpwallet` now rejects any symlink component in the output path, including a
symlink to a nonexistent target that `fs::exists()` previously followed. This
prevents a local RPC caller from making the node create a dump outside the
intended directory through a planted symlink. Existing regular files are still
refused. Mainnet continues to disable `dumpwallet` entirely.

## P2SH(P2PK) warning

P2SH(P2PK) cannot be rejected at output creation: a P2SH output contains only
the script hash, so the redeem script (and whether it is P2PK) is invisible
until the output is spent. Banning all P2SH outputs would also break nested
SegWit.

`AreInputsStandard` now logs a clear operator warning when a P2SH spend reveals
a P2PK redeem script. The spend remains allowed; rejecting it at PQ activation
would freeze the funds earlier than the ECDSA sunset. This is a warning, not a
consensus or relay rejection.

No consensus rule or activation height is changed.
