# RCPU Core v2.2.22

## Etchash log throttling and orphan/mining follow-ups

v2.2.22 addresses the v2.2.21 review findings. No consensus rule or activation
height changes.

### Fixes

- **A-1**: the "Etchash cache unavailable" warning is rate-limited to one
  message per 60 seconds and includes a cumulative dropped-batch count.
- **A-2 (partial)**: deferred orphans are re-added to a workset only while that
  peer still has a workset entry, so a disconnected peer ID is not recreated.
- **A-3**: orphan weight is now exposed through a test hook; tests assert
  weight is nonzero before eviction and returns to zero after.
- **A-4**: the cache-unavailable reason constant moved to `pow.h`.
- **A-5**: `verifychain` logs the exact number of historical PoW checks skipped.
- **A-6**: `MAX_ORPHAN_BYTES` renamed to `MAX_ORPHAN_WEIGHT` to match the
  transaction-weight unit.
- **N-4 (partial)**: block-template solving aborts immediately on an Etchash
  cache miss instead of spinning through the nonce range; share validation
  reports `cache_unavailable`.
- **R-2**: the IBD-only open gate is explicitly documented as accepted, with
  the headers-first sync rationale.

### Still open

- N-3: cache disk writes remain on the validation thread.
- N-1: functional tests for no-penalty header drop and verifychain skip.
- A-2: timer-driven deferred-orphan queue.
- M-2, M-4 and historical Low items.