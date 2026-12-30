# RCPU Core v2.4.1

## Change-address reservation and assignment contract fixes

v2.4.1 is a wallet-layer follow-up to the v2.4.0 change-rotation work. No
consensus, activation, transaction-format or address-format changes.

### Fixes

- **N1**: `GenerateNextPQKey` now returns the allocated index through an output
  parameter; PQCT change no longer infers it from `next_internal - 1`.
- **N2**: a locked wallet without a PQCT note key now reports that the wallet
  must be unlocked, instead of returning the misleading "invalid address" error.
- **N3**: the most recently allocated internal PQ index is reused while it has
  never appeared in a wallet transaction. Failed/retried transaction
  construction no longer burns a fresh key every time.
- **N5**: falling back to the index-0 change address now writes a log message.
- **N7**: unit coverage now asserts that the stored newest internal key is
  reused before use, and that PQCT change pays the PQCT script of that new
  internal index.

### Still open

- `used` semantics and gap-limit recovery.
- The internal allocation ceiling (2000) still falls back to index 0 with a log.
- keypool, BIP32 derivation, watch-only, PQ multisig, external audit.