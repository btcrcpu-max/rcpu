# RCPU Core v2.0.4

## Key-file write-path hardening

This is a follow-up to v2.0.3.

- On Windows, the protected private DACL is now applied to the temporary key
  file **before** the atomic rename. If the DACL operation fails, the temporary
  file is deleted and the write fails without leaving a newly written final key
  file behind.
- The shared `util/windows_keyfile_acl.h` header is now listed in
  `src/Makefile.am`, so source tarballs produced by `make dist` contain it.
- The Windows token-user lookup uses an aligned buffer type.
- A documentation typo in the v2.0.3 release notes was corrected.

POSIX write behavior is unchanged. No v4 transaction, STARK proof, consensus
rule, activation height, or wallet DB format changed; no reindex is required.
The STARK/FRI formal-proof gap remains the documented internal residual risk.
