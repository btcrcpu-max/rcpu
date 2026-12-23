# RCPU Core v2.2.16 — H-1 Etchash entry gate

v2.2.16 closes the H-1 cold-epoch cache path. After IBD, far historical or
future epoch cache misses are rejected without generating a cache. Consensus
and activation heights are unchanged.