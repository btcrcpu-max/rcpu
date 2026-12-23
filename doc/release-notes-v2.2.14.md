# RCPU Core v2.2.14

## Etchash cache architecture, signing isolation and build fixes

v2.2.14 is a network/supply-chain hardening release on top of v2.2.13. No
consensus rule, activation height or CT sunset changes.

### Fixes

- **H-1**: Etchash epoch caches are persisted to `<datadir>/etchash_cache` with
  magic/SHA-256 validation and atomic rename, use single-flight generation per
  epoch, and are prefetched after `ConnectTip` for the next epoch. Cache
  generation no longer holds the old global generation lock for the whole
  16 MiB build. This removes the epoch-rotation rebuild behavior; a first cold
  epoch can still be built once.
- **L-1**: `etchash::mulmod` now uses a 128-bit product (with a non-overflowing
  fallback on MSVC) instead of the 64-bit shift loop.
- **S-02**: Linux release signing is moved out of the build job; the build job
  no longer imports the release private key.
- **M-1**: adds `contrib/ct/scan-ct-sunset.py`, a read-only chain scanner for
  CT sunset evidence.
- **H-2 wording**: v5 documentation/comments now state the 64-bit soundness cap
  instead of claiming 128-bit security.
- **Build fix**: use the fork's permitted fs wrappers for cache paths and join
  Etchash prefetch workers at process exit.

### Not changed

- v5 is not activated by this release; H-2's independent audit/differential
  requirements remain a 60000 gate.
- M-2 global consensus flag, M-3/M-4/M-6 of the previous audit, and remaining
  Low items are still open.