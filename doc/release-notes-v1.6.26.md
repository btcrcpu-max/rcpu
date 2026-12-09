# RCPU Core v1.6.26

## Secure file creation

Added `OpenFileForWrite()`:

- POSIX: `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0600;
- Windows: `CreateFileW(..., CREATE_NEW, ...)`.

`dumpwallet` now writes through this handle instead of `std::ofstream`, so the
final-component symlink cannot be swapped in after the RPC path check. This
closes the remaining dumpwallet TOCTOU window. Parent symlinks such as macOS
`/tmp` remain usable.

`fs_tests/...open_file_for_write...` covers existing-path refusal and symlink
refusal.

## Fee accumulation test

Added a `confidential_validation_tests` case with two MAX_MONEY fee outputs;
`CheckedAdd` must reject the overflow.

## CT sweep coverage

`feature_ct_sweep_rpc.py` now covers two CT inputs, a transparent balance in
the same wallet, and `dry_run=true` (no broadcast, no balance change).

No consensus rule or activation height changes.
