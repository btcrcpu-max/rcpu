# RCPU Core v2.2.10

## Wallet-key memory hygiene and Etchash parameter guard

v2.2.10 is a small hardening release on top of v2.2.9. No consensus rule,
proof format or activation height changes.

### Fixes

- **Wallet-key deserialization**: `DeserializePqctWalletKey` now uses an RAII
  secret cleaner, so a failed validation of a parsed ML-DSA65/ML-KEM768 key
  bundle cleanses secret vectors before returning. This closes the heap
  residue path reported by the 2026-12-22 follow-up audit.
- **Etchash legacy-endian guard**: `CheckDualAlgoConsistency()` now rejects a
  chain configuration where `nEtchashBigEndianHeight >
  nDualAlgoActivationHeight`; on such a chain the legacy little-endian branch
  would be reachable. Production mainnet/testnet/regtest parameters satisfy
  the rule.

### Not changed

- CT wallet cutoff remains 38560 and consensus sunset remains 40000.
- PQCT v4/v5 activation heights and v5 proof semantics are unchanged.
- This is an internal review, not an external audit.
