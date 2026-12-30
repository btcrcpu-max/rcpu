# RCPU Core v2.5.0

## Transparent PQ M-of-N

`OP_CHECKPQMULTISIG` (0xbc) activates on mainnet at **height 90000**
(testnet 50000, regtest 600). This is a height-based hard fork and requires
node/operator upgrades before the activation height.

### Template

```text
<m> <h1> ... <hn> <n> OP_CHECKPQMULTISIG
```

Each signer provides 25 public-key shards and 42 signature shards (67 items).
Up to 5 keys and 3 required signatures are supported. Hashes are unique and
signer groups must be in strictly increasing hash-index order.

### Policy / wallet

- Template-specific P2WSH witness stack ceiling 256 (excluding witnessScript);
  2-of-3 uses 134 and 3-of-5 uses 201.
- `MAX_STANDARD_PQ_CHECKS` raised to 32 and counts signatures.
- ECDSA-sunset classification recognizes the M-of-N template.
- New RPCs: `createpqmultisig`, `importpqmultisig`, `getpqpubkey`.
- PSBT partial signatures use proprietary field type 0x19; `combinepsbt` and
  `walletprocesspsbt` support multi-signer finalization.
- Watch-only script registration persists as `walletpqmultisig`.

### Limits

No PQCT multisig, no threshold signatures, no timelock/recovery composition,
no BIP32 for PQ keys. No external audit; internal review and tests only.

### Regression tests

- `wallet_pq_multisig.py`: 2-of-3, 3-of-5, watch-only import, wallet reload,
  multi-signer PSBT merge/finalization, and post-ECDSA-sunset spend.
- Updated `feature_pq_input_limit.py` and `txvalidation_tests` for the
  signature-based PQ check budget.