# RCPU Core v2.2.3

## CT `sweepct` follow-up

v2.2.3 is a wallet patch on top of v2.2.2. No consensus, PQ CT v5 wire format
or activation height changes.

### Fixes

- `sweepct` now refuses to sweep if any confirmed, unlocked legacy-CT output
  cannot be spent or unblinded. Previously such outputs were silently skipped,
  which could leave funds behind after a user believed the wallet was fully
  migrated. The error reports how many outputs need manual inspection.
- Wallet sunset checks and the v2.2.2 selected-input accounting remain in place.
- The `sweepct` regression test now asserts the exact transparent amount
  received, not only that the dry run succeeds.

### Context

This closes the R-1/R-2 follow-up in the 2026-12-20 audit review. The CT
migration cutoff remains 38560 and consensus CT sunset remains 40000. Users
must upgrade and migrate before 38560; `force=true` is only the emergency
window before 40000.
