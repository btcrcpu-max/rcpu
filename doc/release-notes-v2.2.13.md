# RCPU Core v2.2.13

## Etchash cache rate limit and process-wide CT relay budget

v2.2.13 is a network-hardening release on top of v2.2.12. No consensus rule or
activation height changes.

### Fixes

- **H-1 (mitigation)**: the Etchash LRU cache is enlarged from 2 to 4 epochs and
  cache generation is now globally rate-limited to one per 5 seconds. The
  self-declared `hashRandomX` precheck is only a cheap over-target filter, not
  proof; an attacker can still trigger one first-time cache build, but cannot
  drive continuous rebuilds. Node operators must still treat Etchash cache
  generation as a DoS surface.
- **H-2 (tx/orphan paths)**: a process-wide CT/PQCT proof-byte budget (2 MB
  burst, 64 KiB/s refill) now backs the per-peer budget for transaction relay
  and orphan replay. Block validation is intentionally not charged to this
  bucket.
- **M-5**: the pre-push hook now refuses to move an already-published release
  tag (`remote_sha` must be all-zero).

### Not changed

- H-1's recommended architectural fix (moving cache generation off the
  validation path) is not complete; the rate limit is a mitigation.
- M-1 (height-gated consensus tightening), M-2/M-3/M-4/M-6, and Low items are
  not addressed in this release.
- CT wallet cutoff 38560 and consensus sunset 40000 are unchanged.
