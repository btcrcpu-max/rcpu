# PQClean ML-DSA-65 (vendored, verification only)

Source: https://github.com/PQClean/PQClean
Commit: `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`
Path: `crypto_sign/ml-dsa-65/clean` plus `common/fips202.*`,
`common/randombytes.*`, and `common/compat.h`.

License: CC0 for the ML-DSA implementation; the Keccak code carries its
public-domain/MIT notices in the source headers. See the upstream `LICENSE`
and per-file notices.

Status: **not audited for production consensus use.** This is an integration
and test-vector step. Verification uses public data; signing is included only
so the KAT/round-trip tests can generate vectors. Do not wire this into a
consensus rule until the internal audit in the migration plan is complete. A
paid external audit is optional and not required by the project decision.

Local changes: none to the cryptographic code. The RCPU wrapper is
`mldsa65.h` / `mldsa65.cpp`; it only enforces sizes/context length and calls
`PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify`.
