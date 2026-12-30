# RCPU Core v2.4.1 - change-address reservation fixes

v2.4.1 makes PQ change allocation return the actual index, reuses an unused
internal change index across retries, improves the locked-wallet PQCT error,
and adds direct change-index tests. No consensus or wallet-format change.