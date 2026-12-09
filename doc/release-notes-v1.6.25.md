# RCPU Core v1.6.25

## Parameter documentation guard

`doc/consensus-params.md` now carries the live height-32316 values:

- nMinimumChainWork: `000...16e29b399f1fe`
- defaultAssumeValid: `7875c770...cbf5e8fe`

`contrib/verify_params_doc.py` runs in CI and fails if either value drifts
from `kernel/chainparams.cpp`.

## Regression tests

- `pow_tests/asert_overflow_guard`: INT64_MAX time difference with a
  non-negative ideal target clamps to powLimit.
- `wallet_backup_symlink.py` now raises SkipTest when symlink creation is not
  permitted (Windows without developer mode), instead of failing the suite.

## RPC body size configuration

`-rpcserverbodysize=<n>` sets the HTTP request body limit. Default is 16 MiB,
clamped to [1, 32 MiB], and the effective value is printed at startup. This
keeps `submitblock` full-block hex working while letting pools tune memory.

## Not changed

- The final-target symlink check cannot fully close a local TOCTOU race
  between RPC validation and sqlite/file creation; an O_NOFOLLOW create helper
  is still a follow-up.
- No consensus rule or activation height changed.
