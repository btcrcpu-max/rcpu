# RCPU Core v1.6.28

## CT stop margin raised to five days

`CT_SUNSET_MARGIN` is now **1440 blocks** (5 days at 5-minute blocks), up from
12 (~1 hour). Mainnet wallet CT send/receive/migration therefore stops at
**38560**, not 39988; consensus still freezes at 40000. Testnet stops at
33560. Regtest keeps a 12-block margin so CT functional tests remain usable.

`getbalances` now uses the same helper and returns `stop_height = 38560`; the
warning threshold is the 30-day `CT_SUNSET_WARN_MARGIN` rather than a
hardcoded 39000, so testnet/regtest also warn.

## dumpwallet fail-closed writes

`dumpwallet` checks `ferror()` before `fclose()`. A short write or ENOSPC now
returns an RPC error instead of a seemingly successful, truncated private-key
backup.

## RPC body size validation

`-rpcserverbodysize` now rejects values outside [1, 32 MiB] at startup instead
of silently clamping 0/negative to 1 byte.

## Tests

- `fs_tests` uses a random temp suffix to avoid stale-directory false failures.
- CT sweep test now verifies the 0.1 transparent UTXO is not spent.
- `verify_params_doc.py` checks the 1440 margin and 38560 derived stop height.

No consensus rule or activation height changes.
