# RCPU Core v2.4.2

## PQ change-used tracking across transparent and PQCT outputs

v2.4.2 is a wallet-layer follow-up to the v2.4.1 review. No consensus,
activation, transaction-format or address-format changes.

### Fixes

- **N9**: `GetOrCreatePQChangeAddress` now considers both transparent PQ scripts
  and PQCT scripts when deciding whether an internal index has been used. A
  PQCT change output therefore prevents the same index from being reused by a
  later transparent change (and vice versa).
- **N8**: unused-index detection is maintained as an incremental set built once
  from the wallet and updated in `AddToWallet` / `LoadToWallet`; it no longer
  scans the whole `mapWallet` on every transaction construction.
- **N10**: the rare index-0 PQCT note-key fallback now writes an explicit log
  message.
- The PQCT unit test now verifies that after committing a PQCT spend, the next
  change allocation picks a higher internal index and does not reuse the PQCT
  change script.

### Still open

- `used` field / gap-limit recovery semantics (N4).
- Internal range ceiling 1000..1999 (N6); fallback is logged.
- keypool, BIP32 derivation, watch-only, PQ multisig, external audit.