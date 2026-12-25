# RCPU Core v2.2.21

## Etchash verification and orphan-pool follow-ups

v2.2.21 addresses the v2.2.20 review findings and completes several residual
items. No consensus rule or activation height changes.

### Fixes

- **VerifyDB follow-up**: when a historical Etchash cache is unavailable,
  `verifychain` now skips only the PoW check and still runs merkle,
  transaction, undo and coin checks. It no longer skips the rest of the block.
- **R-6**: if the process-wide CT proof budget rejects a transaction/orphan,
  the peer budget is refunded. Orphans deferred by the budget are re-added to
  the peer work set instead of disappearing permanently.
- **M-6**: the orphan pool now has a 32 MiB transaction-weight byte cap in
  addition to the count cap.
- **N-2**: a distant-epoch cache miss is logged at normal warning level.
- **N-5**: the cache-unavailable reason is a shared constant.
- **N-1 (partial)**: added a wrong-epoch cache-file regression test and an
  orphan byte-cap test.

### Still open

- R-2 (IBD build window), N-3 (disk write on validation thread), N-4 (mining
  cache-miss reporting), M-2 (v5 STARK gate), M-4 (reproducible builds), and
  functional tests for no-penalty / verifychain skip.