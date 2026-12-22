# Review response: seven-item fix proposal (2026-12-22)

This is a project review, not an independent audit.

## Implemented in v2.2.11

- **H-3**: ML-DSA-65 signing/keygen stack temporaries are wiped with a volatile
  zeroing helper. `memset` alone can be optimized away, so the implementation
  does not rely on it.
- **H-4**: ML-KEM-768 keypair/encapsulation/decapsulation temporaries are wiped
  on both success and RNG-failure paths.
- **H-1**: version-3 CT transactions are no longer automatically replaceable
  merely because nVersion is 3; they must signal BIP125 like other transactions.
- **L-3**: Etchash cache-generation messages use `LogDebug`.

## Rejected or deferred

- **M-1**: `LogWarning` has no category argument in this tree (the proposed
  `LogWarning(BCLog::VALIDATION, ...)` would not compile), and warnings are not
  covered by the unconditional-info rate limiter. The current `LogPrintf`
  high-hash lines are already rate-limited per source location at 1 MiB/hour.
  No change is safer than the proposed change.
- **H-2**: charging BLOCK/CMPCTBLOCK proof bytes to the same per-peer budget can
  throttle or penalize honest block download/sync; a global budget that only
  logs on exhaustion does not protect against the stated DoS. This needs a
  separate, carefully tested block-validation rate-limit design.
- **H-5**: `dumpwallet` already includes the `walletpqkey` record and
  `createfromdump` restores it. Skipping it would intentionally lose the wallet's
  ML-DSA/ML-KEM spending keys on restore. A PQ-key backup must not be removed
  without a replacement recovery path; no change was made.
