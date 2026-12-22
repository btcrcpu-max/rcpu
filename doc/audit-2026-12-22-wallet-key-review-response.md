# Review response: wallet-key follow-up audit (2026-12-22)

This is a project review, not an independent audit.

## Confirmed and fixed in v2.2.10

- **High — wallet-key secret residue**: `DeserializePqctWalletKey` copied the
  ML-DSA65 and ML-KEM768 secret vectors into `parsed`; validation failures
  returned without cleansing them. An RAII secret cleaner now erases both
  secret vectors on every failure path.
- **Etchash parameter guard**: the production chains had no reachable
  little-endian Etchash branch, but a custom chain with
  `nEtchashBigEndianHeight > nDualAlgoActivationHeight` could. The consistency
  check now rejects that configuration. (The report's suggested inequality
  direction was corrected: valid means big-endian activates no later than the
  dual-algo activation height.)
