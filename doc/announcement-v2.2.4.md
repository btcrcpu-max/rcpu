# RCPU Core v2.2.4 — CT migration hardening

Use v2.2.4 before the CT cutoff.

- Legacy CT wallet cutoff: **38560**
- Consensus CT sunset: **40000**

## What changed

- `sweepct` now skips unreadable/unspendable confirmed CT outputs by default
  and reports them in the result. A single attacker-sent dust CT output can no
  longer block the entire migration. Use `skip_unreadable=false` to restore
  fail-closed behavior.
- The sweep leaves a 1000-sat transparent CPFP anchor owned by the wallet.
  RBF is disabled on mainnet; the anchor lets a stuck sweep be fee-bumped by a
  child transaction.
- The result reports skipped unconfirmed and locked CT outputs.
- PQ CT v5 transparent outputs now obey the post-PQ P2PK/P2TR ban.

## Do this now

1. Back up the wallet.
2. Upgrade to v2.2.4.
3. Run `sweepct <transparent-rcpu1-address> 5 true`.
4. Check `skipped_*` fields and the amount.
5. Broadcast `sweepct <transparent-rcpu1-address> 5 false`.
6. Confirm before 38560.

No consensus activation height changed. This remains an AI-assisted internal
audit; no external audit is claimed.
