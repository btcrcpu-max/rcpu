# RCPU Core v1.6.17

## GUI confidential-balance migration

The Overview page now has a **Migrate confidential balance...** button while
the wallet holds a known CT balance and the CT sunset has not passed. It:

- asks for a transparent `rcpu1...` destination;
- rejects confidential destinations;
- confirms the irreversible, non-RBF transaction;
- selects all confirmed wallet-owned confidential outputs;
- creates and signs the sweep with transparent bech32 change;
- broadcasts it and reports the txid.

A matching `sweepct <address> <fee_rate> <dry_run>` RPC is included for
scripting and recovery, with a regtest end-to-end test. `feature_ct_sweep_rpc.py`
mines a confidential balance, calls `sweepct`, and verifies it moved to a
transparent output.

## PQ wallet regression coverage

Adds two regtest tests:

- `wallet_pq_encrypt_after_key.py`: create the PQ key first, then encrypt the
  wallet, unlock, and spend;
- `wallet_pq_backup_spend.py`: back up a funded PQ wallet, restore it, and spend
  the restored PQ output.

These cover wallet-encryption and backup paths that previously only had
address-level coverage.

## Verification

CI build, build-gui, make-check, functional tests and source smoke all pass.

This release includes v1.6.16 PQ button/encryption fixes, v1.6.15
wallet-custodied PQ support and all earlier CT/PQ fixes. No consensus rule or
activation height is changed.
