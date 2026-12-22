# RCPU Core v2.2.10 — wallet-key cleansing and Etchash guard

v2.2.10 is a hardening release; consensus and activation heights are unchanged.

- Failed PQCT wallet-key deserialization now cleanses the parsed ML-DSA65 and
  ML-KEM768 secret vectors before returning.
- `CheckDualAlgoConsistency()` rejects configurations where
  `nEtchashBigEndianHeight > nDualAlgoActivationHeight`, making the legacy
  little-endian Etchash branch unreachable on valid dual-algo chains.

CT wallet cutoff remains 38560; consensus CT sunset remains 40000. This is an
AI-assisted internal review, not an external audit.
