# RCPU Core v2.2.6 — release artifact hardening

v2.2.6 reissues the v2.2.5 release-artifact fixes after a packaging path typo
prevented the Linux tarball from being built. Consensus, the v5 wire format and
all activation heights are unchanged.

- Linux binaries are stripped of debug information.
- The build forces a non-executable stack; release CI fails if `GNU_STACK` has
  an execute bit.
- The Linux tarball includes README, license, release notes, the release public
  key and an inner SHA256SUMS manifest.
- The release page publishes SHA256SUMS.txt and the detached GPG signature
  SHA256SUMS.txt.asc.

CT migration cutoff remains 38560; consensus CT sunset remains 40000. This is
an AI-assisted internal audit; no external audit is claimed.
