# RCPU Core v2.2.11

## Temporary-secret cleansing and CT RBF policy

v2.2.11 is a hardening release on top of v2.2.10. No consensus rule or
activation height changes.

### Fixes

- **ML-DSA-65**: signing key generation/signing stack temporaries are wiped with
  a volatile zeroing helper on success and RNG failure paths.
- **ML-KEM-768**: keypair/encapsulation/decapsulation temporaries are wiped with
  the same volatile helper.
- **CT RBF policy**: RCPU transaction version 3 is the CT version, not Bitcoin
  Core TRUC v3. The mempool no longer treats every v3 transaction as
  automatically replaceable; v3 must opt in to BIP125 replacement like other
  transactions. `sweepct` already sets replaceable=false and is unaffected.
- **Etchash cache logs**: cache-generation messages are now `LogDebug` instead
  of unconditional `LogPrintf`.

### Not changed

- PoW failure logs remain `LogPrintf`; they are already covered by the
  per-source-location 1 MiB/hour unconditional-info rate limiter. Switching
  them to `LogWarning` would bypass that limiter.
- Block/CMPCTBLOCK CT-proof budgeting and dumpwallet PQ-key handling were not
  changed; see the audit review response.
- CT wallet cutoff 38560 and consensus sunset 40000 are unchanged.
