# RCPU Core v2.2.5 — release artifact hardening

v2.2.5 is a release-engineering update. Consensus, the v5 wire format and all
activation heights are unchanged.

## What changed

- Linux binaries are stripped of debug information.
- The build forces a non-executable stack (`-Wl,-z,noexecstack`); release CI
  fails if `GNU_STACK` is executable.
- The Linux tarball now includes README, license, release notes, the RCPU
  release public key and an inner SHA256SUMS manifest.
- The release page continues to publish SHA256SUMS.txt and its detached GPG
  signature SHA256SUMS.txt.asc.

## Verification

1. Verify SHA256SUMS.txt.asc with RCPU-DEV-GPG-KEY.asc.
2. Verify the downloaded tarball with SHA256SUMS.txt.
3. Unpack and verify the contained files with the inner SHA256SUMS.

CT migration cutoff remains 38560; consensus CT sunset remains 40000. This is
an AI-assisted internal audit; no external audit is claimed.
