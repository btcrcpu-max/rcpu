# RCPU Core v2.0.3

## PQ wallet key-file hardening

This is a security follow-up to v2.0.2.

### `pq_keyfile` KDF

The ML-DSA-65 wallet key file used by `rcpu-pq-tool` now writes
PBKDF2-HMAC-SHA512 with **600,000** iterations. Decryption accepts both the new
600,000 value and the legacy 200,000 value, so existing PQ key files remain
readable and can be migrated with `rekey`. Legacy v1.6.5 key files continue to
be supported with their historical 200,000-iteration derivation.

### Shared Windows ACL handling

Windows key-file handling is now shared between `pq_keyfile` and
`pqtc` wallet-key files:

- writes set a protected DACL for the current user, SYSTEM and Administrators,
  so broad inherited access from a shared parent directory is removed;
- reads accept only the file owner, the current process user, SYSTEM and
  Administrators;
- object/callback allow ACEs are rejected rather than being parsed with an
  ambiguous SID offset;
- a failed ACL query/set fails closed.

POSIX permission checks are unchanged.

## Compatibility

No v4 transaction, STARK proof, consensus rule, activation height, or wallet DB
format changed. No reindex is required. The STARK/FRI formal-proof gap remains
the documented internal residual risk.
