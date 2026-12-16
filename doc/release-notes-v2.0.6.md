# RCPU Core v2.0.6

## Oversized-v4 orphan fairness and gate coverage

This release addresses the v2.0.5 audit's new low findings.

- The orphan pool still allows at most four oversized PQ CT v4 orphans in
  total, but now also limits a single peer to one such slot. A peer can no
  longer occupy all four slots and starve other peers' transactions.
- Per-peer oversized-v4 counts are released on every removal path, including
  peer disconnect, expiry and orphan-pool overflow.
- `orphanage_tests` is now part of the CI and release consensus-gate suite
  lists, including the fail-closed "suite executed" checks.
- The v2.0.5 build-verification notes now link the verified CI and release
  workflow runs instead of relying only on local log filenames.

## Open risks

H-1 (320,916-byte proof cost/economics and the byte-based P2P throttle) and
H-2 (formal STARK/FRI soundness and ZK proof) remain open accepted research
risks. This release does not claim to close them. No v4 transaction, STARK
proof, consensus rule, activation height, or wallet DB format changed; no
reindex is required.
