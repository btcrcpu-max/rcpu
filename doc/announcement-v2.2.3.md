# RCPU Core v2.2.3 — CT migration safety follow-up

RCPU Core v2.2.3 is a wallet patch. Consensus, PQ CT v5 wire format and all
activation heights are unchanged.

## Upgrade if you still hold legacy CT

Mainnet wallet CT cutoff is **38560**; consensus CT sunset is **40000**.

v2.2.3 hardens `sweepct` further:

- if any confirmed, unlocked legacy-CT output cannot be spent or unblinded,
  `sweepct` now refuses and reports how many outputs need manual inspection;
- it no longer silently skips such outputs and lets a user believe migration
  was complete.

Use v2.2.3, run `sweepct <transparent-address> <fee_rate> true` first, then
broadcast. Do not wait for the cutoff.

This remains an AI-assisted internal audit; no external audit is claimed.
