# Review response: v2.2.4 release artifact audit (2026-12-21)

This is a project response to the artifact-level audit, not an independent
audit. The report's static analysis of the tar contents is largely accurate.

## Accepted and fixed in v2.2.5

- **B-2 (unstripped binaries)**: Linux release packaging now runs
  `strip --strip-all` on every binary and fails if `.debug_*` remains.
- **B-3 (executable stack)**: the build adds `-Wl,-z,noexecstack`; the Linux
  packaging step fails if `GNU_STACK` has an execute bit.
- **B-9 / B-1 package metadata**: the Linux tarball now contains `README.md`,
  `COPYING`, `RELEASE-NOTES.md`, `RCPU-DEV-GPG-KEY.asc` and an inner
  `SHA256SUMS` manifest, in addition to the five binaries.
- **B-1 inner signature**: v2.2.7 adds `SHA256SUMS.asc`, a detached signature
  of the inner manifest, and publishes the release-key fingerprint in README.

## Qualification on B-1

The release was not unsigned. Each release publishes the outer
`SHA256SUMS.txt` and detached `SHA256SUMS.txt.asc` as separate GitHub release
assets, signed with the documented release key. The specific tarball examined
by the audit did not contain its own manifest; v2.2.5 adds that inner manifest
and the license/README metadata. Signing and publishing of the outer checksum
remains unchanged and free.

## Other artifact findings

- **B-4 (CET)** is a hardening gap, not a bug. Enabling `-fcf-protection=full`
  needs separate validation against RandomX JIT code pages; it is deferred.
- **B-5 (seed concentration)** is an operations/infrastructure issue requiring
  independent seed operators and DNS; no money is allocated for this patch.
- **B-6 (dependency versions)** is a maintenance/CVE-tracking issue; no
  dependency upgrade was made in this patch.
- **B-7 (unattributed IPs)** is likely static-library data; reproducible
  builds are needed to attribute it.
- **B-8** uses standard Bitcoin Core RPC examples; no project-controlled
  payment address was identified.

## Source-level High items

H-1/H-2 (CT/ECDSA sunset) and H-5 (legacy output retirement) are intentional
schedule/design choices with user-warning implications. H-3 (unreviewed v5
STARK) remains a risk accepted under the no-external-audit project decision.
H-4 (note ciphertext not bound to recipient address) is a malicious-payer
griefing/UX risk; binding it would require a v5 note-format change. These are
not silently claimed as fixed by v2.2.5.
