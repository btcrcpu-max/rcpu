# RCPU Core v2.3.0

## Multiple PQ receive addresses (wallet layer only)

v2.3.0 adds on-demand multi-address PQ wallet custody. Consensus, activation
heights, transaction formats and address formats are unchanged.

### Added

- Each wallet keeps its legacy index-0 ML-DSA-65 key and can allocate additional
  external PQ receive addresses. Every record has independent ML-DSA-65 and
  ML-KEM-768 note keys, an independent PQ P2WSH address and a PQ CT v2 address.
- `getnewaddress "" pq` allocates the next external PQ address;
  `getrawchangeaddress "pq"` allocates the next internal index (1000+).
- `getpqaddress` accepts `index` or `new=true`;
  `getpqctaddress` accepts `index` or `new=true`;
  `getpqinfo` reports `next_external`, `next_internal` and an `addresses` array.
- The Qt Receive page has a **New PQ address** button alongside **PQ address**.
- Extra records are stored in the `walletpqextra` wallet record with a new
  wallet minversion. Old wallets keep their existing `walletpqkey` record and
  migrate lazily: generating the first extra address writes the new set and
  raises the minversion so old clients refuse the wallet.
- Extra ML-DSA/PQCT records are encrypted and decrypted with the wallet master
  key; addresses remain readable while locked.

### Not changed / limitations

- No BIP32-style derivation, watch-only import, pre-generated keypool or
  `used`/gap-limit recovery workflow yet. Addresses are generated on demand.
- Automatic change still uses the legacy index-0 PQ key. Changing the automatic
  change path is deferred to a later release.
- The legacy index-0 record and existing PQCT outputs remain spendable; the
  new extra set is additive.
- `wallet_pq_key.py` and the new `wallet_pq_multi_address.py` cover legacy
  index-0 behavior, multiple addresses, PQCT at a non-zero index, backup and
  restore, encrypted wallets and encrypt-after-key.