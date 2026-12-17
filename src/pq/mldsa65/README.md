# PQClean ML-DSA-65 (vendored)

Source: https://github.com/PQClean/PQClean
Commit: `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`
Path: `crypto_sign/ml-dsa-65/clean` plus `common/fips202.*`,
`common/randombytes.*`, and `common/compat.h`.

License: CC0 for the ML-DSA implementation; the Keccak code carries its
public-domain/MIT notices in the source headers. See the upstream `LICENSE`
and per-file notices.

Status: **vendored and internally reviewed; wired into consensus signing after
the internal audit.** It has not been externally audited, and the CLEAN
implementation is not constant-time. See `doc/pq-mldsa-internal-audit.md` for
the internal review and residual risk. A paid external audit is optional and
not required by the project decision.

Local changes: `randombytes()` failure now fails closed in key generation and
signing (returning -1) instead of silently using uninitialized bytes; otherwise
the cryptographic code is unchanged. The RCPU wrapper is `mldsa65.h` /
`mldsa65.cpp`; it enforces sizes/context length and calls
`PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify`.
