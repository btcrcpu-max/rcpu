# RCPU Core v1.6.32

## Version correction

v1.6.31 was tagged with `configure.ac` still at build 30; the release jobs
correctly refused to publish because `PACKAGE_VERSION=1.6.30` did not match
the v1.6.31 tag. v1.6.32 carries the same two fixes with the version bumped.

## Per-wallet CT popup

The CT sunset popup was a function-level `static bool`, so after the first
wallet showed it, switching to another wallet never popped again. It is now a
`QSet<QString>` keyed by `WalletModel::getWalletName()`: each wallet shows the
warning once per GUI session.

## Derived CT stop-height check

`contrib/verify_params_doc.py` no longer hardcodes `38560`. It parses the
mainnet `nCTSunsetHeight` from `kernel/chainparams.cpp` and
`CT_SUNSET_MARGIN` from `wallet/ct_sunset.h`, computes the stop height, and
compares that to `doc/consensus-params.md`. Reads are explicitly UTF-8 so the
verifier also runs on Windows.

No consensus or wallet behavior change.
