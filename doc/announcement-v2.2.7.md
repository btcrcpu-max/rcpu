# RCPU Core v2.2.7 — self-verifying Linux tarball

v2.2.7 is a release-engineering patch. Consensus, the v5 wire format and all
activation heights are unchanged.

The Linux tarball now contains `SHA256SUMS.asc`, a detached GPG signature of the
inner `SHA256SUMS` manifest, plus the public release key. README states the
fingerprint:

```text
934D5BC95DD4B3ACFEF521B9547633501FE4B8EE
```

The release page continues to publish outer `SHA256SUMS.txt` and
`SHA256SUMS.txt.asc`. CT migration cutoff remains 38560; CT sunset remains
40000. This is an AI-assisted internal audit; no external audit is claimed.
