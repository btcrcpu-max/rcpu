# RCPU Core v2.2.20

## Etchash cache-miss semantics and fetch/cleanup hardening

v2.2.20 addresses the incremental audit findings around the v2.2.19 Etchash
cache gate. No consensus rule or activation height changes.

### Fixes

- **R-1 (Medium)**: an Etchash cache miss for a distant epoch is now reported as
  "unknown", not as invalid proof of work. P2P header batches are dropped
  without banning the peer, and `verifychain` skips those historical PoW checks
  with a warning instead of reporting a corrupted block database. A node whose
  tip is more than two Etchash epochs behind the network still needs a restart
  to rebuild the missing epoch cache.
- **R-3 (Low)**: cache-build exceptions are caught; the single-flight building
  marker is cleared and waiters are notified. Prefetch thread creation failure
  is caught and does not escape `ConnectTip`.
- **R-4 (Low, partial)**: the cache directory is pruned only when the tip epoch
  changes, not on every connected block. Disk cache writes remain on the
  validation thread.
- **R-5 (Low)**: the disk cache digest now commits to the magic and epoch as
  well as the payload; replacing one epoch file with another is rejected.
- **M-3 residual**: the Release GUI workflow also deletes the imported release
  secret key after signing.

### Not changed

- R-2 (IBD build window), R-6 (CT budget ordering/starvation), M-2 (v5 STARK
  gate), M-6 (orphan byte limit), and the remaining Low items remain open.