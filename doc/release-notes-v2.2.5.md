# RCPU Core v2.2.5

## Release artifact hardening

v2.2.5 is a release-engineering patch on top of v2.2.4. No consensus rule, v5
wire format or activation height changes.

### Build and packaging

- Linux release binaries are stripped of DWARF/symbol tables before packaging;
  the release workflow fails if debug sections remain.
- The build adds `-Wl,-z,noexecstack`, and the release workflow asserts
  `GNU_STACK` has no execute bit. This closes the executable-stack finding that
  came from static RandomX linkage.
- The Linux tarball now contains the release `README.md`, `COPYING`, release
  notes, `RCPU-DEV-GPG-KEY.asc`, and an inner `SHA256SUMS` manifest in addition
  to the five binaries.
- The GitHub release still publishes the outer `SHA256SUMS.txt` and detached
  `SHA256SUMS.txt.asc`. Verify the tarball with the signed outer checksum, then
  verify the contained files with the inner manifest.

### CT migration

No change to the v2.2.4 CT sweep behavior or the cutoff schedule:

- Wallet CT cutoff: 38560
- Consensus CT sunset: 40000

This remains an AI-assisted internal audit; no external audit is claimed.
