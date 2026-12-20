# RCPU Core v2.2.2

## CT migration / `sweepct` fix

v2.2.2 is a wallet patch release on top of v2.2.1. It does not change
consensus rules, the v5 wire format or activation heights:

- Mainnet PQ CT v5: no earlier than 60000; go/no-go at 60000 - 2016.
- Testnet v5: 40000. Regtest v5: 600.
- Mainnet CT sunset remains at 40000; the wallet stops building confidential
  spends at 38560. Use `sweepct` well before 38560, or `sweepct ... true`
  (force) only for the emergency window up to 40000.

### Fixes

- `sweepct` now computes the recipient amount from the **confirmed, unlocked
  legacy-CT inputs it actually selected**, instead of the wallet-wide
  confidential balance. Unconfirmed, locked and PQCT outputs can no longer
  make a sweep fail with `insufficient funds`.
- `sweepct` refuses to broadcast if the resulting transaction would leave a
  positive confidential change output.
- `sweepct` validates that `fee_rate` is positive and within CAmount range.
- Wallet sunset checks use the connected chain tip (with local height as a
  fallback), so an unsynced wallet cannot bypass the CT stop-height gate.
- Added functional regression coverage for locked and unconfirmed CT outputs
  during `sweepct`.

### Audit context

This addresses the CT migration findings H-2, M-3, M-4 and M-5 from the
2026-12-20 full audit report. The release remains an AI-assisted internal
audit; no external audit is claimed.
