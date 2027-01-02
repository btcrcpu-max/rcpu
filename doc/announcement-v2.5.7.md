# RCPU Core v2.5.7 - Restored PQ funds are visible automatically

v2.5.7 is a wallet-only recovery fix. There is no consensus or activation-height
change; mainnet PQ CT v5 remains at 100000.

Restoring an older wallet backup now automatically expands missing seed-derived
PQ addresses and rescans when new keys are found. Encrypted wallets do the same
on their first unlock. `importpqseed` also rescans by default. `getpqinfo` now
lists allocated/used addresses and reports real `used` flags.

Wallets with legacy PQ keys created before the seed still need one fresh
wallet.dat backup in addition to the seed; `getpqinfo.seed_legacy_keys` reports
that condition.
