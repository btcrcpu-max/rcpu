# RCPU Core v2.2.2 — CT migration fix

RCPU Core v2.2.2 is a wallet patch release. It does not change consensus,
the PQ CT v5 wire format, or any activation height.

## Why upgrade now

Mainnet CT sunset is at 40000. The wallet stops building confidential spends
at **38560** (5 days at 5-minute blocks). Mainnet is already in the migration
window. Upgrade wallets and use the fixed `sweepct` before 38560. The
`force=true` option remains only for the emergency window between 38560 and
40000.

This release fixes the audit finding that `sweepct` used the wallet-wide
confidential balance while selecting only confirmed, unlocked inputs. Locked,
unconfirmed or PQCT outputs could therefore make a sweep fail with
insufficient funds. `sweepct` now totals exactly the selected inputs, rejects
residual positive confidential change, validates a positive fee rate, and uses
the connected chain tip for the sunset gate.

## Upgrade

- Download v2.2.2 and verify `SHA256SUMS`.
- Back up the wallet first.
- Run `sweepct <transparent-address> <fee_rate> true` as a dry run, inspect the
  result, then run it without `dry_run`.
- Do not wait for 38560 to begin migration.

This remains an AI-assisted internal audit; no external audit is claimed.
