# RCPU Core v2.2.4

## CT migration hardening and v5 output consistency

v2.2.4 is a wallet/consensus-hardening patch on top of v2.2.3. CT sunset
remains 40000; the wallet CT cutoff remains 38560. Mainnet PQ CT v5 remains
scheduled no earlier than 60000.

### `sweepct`

- Unreadable or unspendable confirmed legacy-CT outputs are skipped by default
  and reported in `skipped_unreadable` / `skipped_unreadable_outpoints`. This
  prevents one attacker-sent dust CT output from blocking the whole sweep.
  Pass `skip_unreadable=false` to retain the old fail-closed behavior.
- The result also reports `skipped_unconfirmed` and `skipped_locked`.
- The transaction now leaves a 1000-sat transparent CPFP anchor owned by the
  sending wallet. RBF remains disabled, so this gives users a way to bump a
  stuck migration transaction via CPFP.
- The sweep still refuses residual positive confidential change and validates
  `fee_rate`.

### PQ CT v5

- v5 transparent outputs now obey the existing post-PQ legacy P2PK/P2TR output
  ban. This closes the inconsistency where v5 could create high-risk legacy
  outputs that become unspendable after the ECDSA sunset.
- No v5 wire-format or activation-height change.

### Documentation

- Corrected the PQ schedule comment to the current ~5-minute cadence.
- Updated the PQ migration runbook: the official wallet supports PQ spending;
  `rcpu-pq-tool` is the external/offline-key path.

### Upgrade note

Upgrading from a pre-CT datadir may still require `-reindex-chainstate` where
the coin database format changed. Current v2.2.x wallets do not require a
reindex for this patch.

This remains an AI-assisted internal audit; no external audit is claimed.
