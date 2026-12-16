# RCPU Core v2.0.2

## PQ CT wallet key-file hardening

This is a security follow-up to v2.0.1.

### PBKDF2 iterations

The default PBKDF2-HMAC-SHA512 iteration count for newly written PQ CT wallet
key files is raised from 200,000 to **600,000**. The key-file header already
stores the iteration count; decryption now accepts both 600,000 and the legacy
200,000 value, so existing v2.0.0/v2.0.1 key files remain readable. New
600,000-iteration files are not readable by older binaries.

### Windows key-file ACL check

Windows readers now inspect the file DACL and reject files that grant access
to Everyone (`S-1-1-0`), BUILTIN\Users (`S-1-5-32-545`), Authenticated Users
(`S-1-5-11`), or INTERACTIVE (`S-1-5-4`). POSIX readers already rejected
group/other permission bits. Store key files in a private directory.

## Compatibility

No v4 transaction, STARK proof, consensus rule, activation height, or database
format changed. No reindex is required.

The STARK/FRI formal-proof gap remains the documented internal residual risk;
this release does not change that acceptance.
