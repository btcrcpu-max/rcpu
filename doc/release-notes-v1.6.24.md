# RCPU Core v1.6.24

## submitblock HTTP body regression fixed

v1.6.23 capped HTTP request bodies at 1 MiB. That is smaller than a
`submitblock` hex payload (up to about 8 MiB for a full block), so a production
miner/pool could receive HTTP 413 and fail to submit a valid block.

The cap is now **16 MiB**, comfortably above `2 * MAX_BLOCK_SERIALIZED_SIZE`
plus JSON overhead and below the 32 MiB P2P `MAX_SIZE`.

Regression test: `feature_rpc_body_limit.py` sends a 4 MiB fake block through
`submitblock`; it must reach RPC and fail block decoding, not be rejected by
HTTP.

## backupwallet symlink hardening

`backupwallet` now applies the same final-target symlink rejection as
`dumpwallet`. Parent components are not rejected so macOS `/tmp` and `/var`
continue to work; the final path being a symlink is refused.

Regression test: `wallet_backup_symlink.py`.

## Other

- The P2SH(P2PK) spend warning moved from `LogPrintf` to
  `LogPrint(BCLog::MEMPOOL, ...)`, so it cannot fill debug.log unless mempool
  logging is enabled.
- README current release updated to v1.6.24.
- No consensus rule, activation height or CT/PQ schedule changed.
