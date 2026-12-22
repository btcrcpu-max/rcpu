# RCPU Core v2.2.11 — temporary-secret cleansing and CT RBF policy

v2.2.11 hardens temporary secret handling and corrects CT replacement policy.
Consensus and activation heights are unchanged.

- ML-DSA-65 and ML-KEM-768 stack temporaries are wiped on success and RNG
  failure paths.
- Version-3 CT transactions must opt in to replacement; they are no longer
  automatically replaceable just because nVersion is 3.
- Etchash cache generation messages moved to debug logging.

CT wallet cutoff remains 38560; consensus sunset remains 40000. This is an
AI-assisted internal review, not an external audit.
