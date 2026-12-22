# RCPU Core v2.2.12 — CT relay floor and Etchash precheck

v2.2.12 removes the accidental version-3 (CT) exemption from the absolute
minimum relay feerate, rejects over-target Etchash claims before building the
epoch cache, and adds the missing negative-amount guard to PQ signature
checking. Consensus and activation heights are unchanged.

The 2026-12-22 report's M-1 was checked on-chain: 4,428 bit-30 blocks exist
after 29909, but the maximum same-algorithm gaps were 5,323s (Etchash) and
6,413s (RandomX), below the 12-hour re-anchor threshold; no height change was
made. M-2 requires a consensus-height decision and was not changed in this
release.

CT wallet cutoff remains 38560; consensus sunset remains 40000.
