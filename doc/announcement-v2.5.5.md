# RCPU Core v2.5.5 - deterministic PQ wallet recovery

v2.5.5 adds a wallet recovery seed for deterministic PQ key derivation. New PQ
addresses and automatic change can be recovered from one seed instead of
requiring a new `wallet.dat` backup after every address.

There is no consensus or activation-height change. Mainnet PQ CT v5 remains at
100000.

New RPCs: `dumppqseed` and `importpqseed`. `getpqinfo` now reports `has_seed` and
`seed_legacy_keys`.

Important migration note: keys created before the seed are not derivable from
the seed. A wallet with legacy PQ funds must make one fresh `wallet.dat` backup
after the seed is created. The seed and the backup should be stored separately
and offline.

The seed is 32 bytes exported as 64 hex characters; this is not a BIP39 mnemonic.
Writing a seed raises the wallet version requirement, so do not downgrade the
wallet after using this release.
