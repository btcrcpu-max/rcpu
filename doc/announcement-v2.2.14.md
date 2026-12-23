# RCPU Core v2.2.14 — Etchash cache and signing isolation

v2.2.14 hardens Etchash cache handling and release signing. Consensus and
activation heights are unchanged.

- Etchash caches are persisted, checksum-validated, single-flight and prefetched
  after block connection.
- `mulmod` avoids 64-bit overflow.
- Linux release signing is moved out of the build job.
- Adds a read-only CT sunset scanner and corrects v5 security-level wording.

This is an AI-assisted internal review, not an external audit.