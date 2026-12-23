# RCPU Core v2.2.13 — Etchash cache rate limit and global CT relay budget

v2.2.13 hardens two remote-validation DoS surfaces identified in the
2026-12-23 audit. Consensus and activation heights are unchanged.

- Etchash cache capacity is four epochs, with a global minimum interval of five
  seconds between cache builds. The claimed-hash target filter is not proof;
  this is a mitigation, not a complete cache-architecture fix.
- A process-wide CT/PQCT proof-byte bucket now backs the per-peer bucket for
  transaction relay and orphan replay.
- The pre-push hook refuses to move an existing published release tag.

CT wallet cutoff remains 38560; consensus sunset remains 40000. This is an
AI-assisted internal review, not an external audit.
