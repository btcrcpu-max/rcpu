# RCPU Core v2.5.9 - Early-backup recovery window

v2.5.9 is a wallet-only recovery fix. There is no consensus or activation-height
change; mainnet PQ CT v5 remains at 100000.

A backup made before the first PQ key now restores a small seed-derived window
(external 0..19, internal 1000..1019) and schedules the recovery rescan, so the
first post-backup PQ funds become visible. New PQ address allocation is refused
while a recovery rescan is pending, preventing reuse of an unscanned received
index. Pending-scan and null-chain guardrails were also tightened.

Remaining per-index storage/write-amplification work is unchanged and documented
in the release notes.
