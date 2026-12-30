# RCPU Core v2.4.0

## Automatic change rotation for transparent and PQCT spends

v2.4.0 is a wallet-layer privacy improvement. Consensus, activation heights,
transaction formats and address formats are unchanged.

### Changes

- Automatic transparent PQ change now allocates the next internal PQ index
  (1000+) instead of reusing the legacy index-0 address.
- Automatic PQCT change now uses the PQCT address belonging to that internal
  index, rotating the ML-KEM note key as well as the ML-DSA spend key.
- If an encrypted wallet is locked and cannot generate a new key, transaction
  creation falls back to the existing index-0 PQ change address so unsigned
  transaction construction still works.
- `wallet_pq_multi_address.py` now asserts that automatic transparent change
  creates an internal index and that the rest of the multi-address lifecycle
  still works.

### Limitations

- No keypool, gap-limit recovery, BIP32 derivation or watch-only support yet.
- The internal index range remains 1000..1999.