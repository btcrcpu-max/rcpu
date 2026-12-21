# RCPU Core v2.2.7

## Release artifact signing follow-up

v2.2.7 is a release-engineering patch on top of v2.2.6. No consensus rule, v5
wire format or activation height changes.

### Fixes

- The Linux tarball now includes `SHA256SUMS.asc`, a detached GPG signature of
  the inner `SHA256SUMS` manifest. The package is self-verifying with the
  included `RCPU-DEV-GPG-KEY.asc`.
- README now states the release key fingerprint
  `934D5BC95DD4B3ACFEF521B9547633501FE4B8EE`.
- The outer `SHA256SUMS.txt` and `SHA256SUMS.txt.asc` remain published as
  GitHub release assets.

### Verification

```text
gpg --import RCPU-DEV-GPG-KEY.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS
```

The outer signed checksum should be verified before the tarball; the inner
signature then verifies the contained files.

### CT migration

No change to v2.2.4 CT sweep behavior or cutoff:

- Wallet CT cutoff: 38560
- Consensus CT sunset: 40000

This remains an AI-assisted internal audit; no external audit is claimed.
