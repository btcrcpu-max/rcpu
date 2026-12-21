# RCPU Core v2.2.6

## Release artifact hardening (reissue)

v2.2.6 is a release-engineering patch on top of v2.2.4. v2.2.5's release job
failed before packaging because the tarball step looked for a release-notes
filename without the `v` prefix. This release fixes that path and reissues the
release-artifact hardening. No consensus rule, v5 wire format or activation
height changes.

### Fixes

- Linux release binaries are stripped of DWARF/symbol tables before packaging;
  the release workflow fails if debug sections remain.
- The build adds `-Wl,-z,noexecstack`; the release workflow asserts `GNU_STACK`
  has no execute bit.
- The Linux tarball contains the release `README.md`, `COPYING`,
  `RELEASE-NOTES.md`, `RCPU-DEV-GPG-KEY.asc`, and an inner `SHA256SUMS` manifest.
- The GitHub release publishes the outer `SHA256SUMS.txt` and detached
  `SHA256SUMS.txt.asc`.
- The Linux packaging path now uses `doc/release-notes-v<version>.md`.

### CT migration

No change to the v2.2.4 CT sweep behavior or the cutoff schedule:

- Wallet CT cutoff: 38560
- Consensus CT sunset: 40000

This remains an AI-assisted internal audit; no external audit is claimed.
