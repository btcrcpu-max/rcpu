# PQClean ML-KEM-768 (vendored)

Source: https://github.com/PQClean/PQClean
Commit: `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`
Path: `crypto_kem/ml-kem-768/clean` plus `common/compat.h`,
`common/fips202.h`, and `common/randombytes.h`.

License: CC0 for the ML-KEM implementation; the Keccak code carries its
public-domain/MIT notices in the source headers. See the upstream `LICENSE`
and per-file notices.

Status: **vendored and internally reviewed; used for PQ CT note-key delivery.**
It has not been externally audited, and the CLEAN implementation is not
constant-time. `randombytes()` failure now fails closed in key generation and
encapsulation (returning -1).

The `fips202.c` and `randombytes.c` implementations are shared with the
vendored ML-DSA-65 tree and are not duplicated here. The RCPU wrapper is
`mlkem768.h` / `mlkem768.cpp`; it enforces key, ciphertext, and shared-secret
sizes and calls the PQClean ML-KEM-768 entry points. The test suite includes a
deterministic keypair/encapsulation vector whose output digest was
cross-checked against libsodium's ML-KEM-768 deterministic API.
