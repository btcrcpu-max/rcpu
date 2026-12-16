# RCPU Core v2.0.1

## STARK quotient hardening

This is a security follow-up to v2.0.0. The STARK prover and verifier now
explicitly reject any coset query point where the vanishing polynomial
`Z_T(x) = x^T - 1` is zero. Previously the verifier relied on the query point
never lying in the trace domain; the prover would have used a zero inverse if
the parameter assumptions ever changed.

Under the current `T=128`, `shift=7`, `domain_size=65536` parameters, no coset
point has `x^128 = 1` (equivalently, `7^65536 != 1` in the Goldilocks field),
so honest proofs are unaffected. A regression test locks down this parameter
assumption.

There is no change to the v4 transaction format, STARK proof format, activation
heights, or consensus rules. No reindex is required.

## Audit follow-up notes

- The STARK/FRI formal-proof gap remains the documented internal residual risk.
- The wallet key-file PBKDF2-HMAC-SHA512 count remains 200,000 in this release;
  the external review's 600,000 figure corresponds to the SHA-256 guidance, and
  there is no key-file format change here.
- The Windows key-file ACL check remains a documented low-risk limitation.
