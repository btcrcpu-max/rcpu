# RCPU Core v1.6.11

## CT sunset: safe sweep helper and wallet warning

- `contrib/ct/sweep-to-transparent.ps1` now defaults to 20 sat/vB, refuses
  under 10 sat/vB unless `-AllowLowFee` is explicit, requires 12 blocks of
  headroom before the 39988 cutoff, prints the real `testmempoolaccept`
  fee/vsize, and polls confirmations after broadcast.
- RCPU has no RBF and `bumpfee` rejects transactions with confidential
  outputs. A low-fee CT sweep cannot be replaced; the helper now refuses to
  build near the cutoff instead of creating a permanently stuck transaction.
- `getbalances` now returns `ct_sunset` (height, known CT balance, stop height,
  sunset height, warning) and a `ct_sunset_warning` string when tip > 39000
  with a non-zero confidential balance. The same warning is written to
  `debug.log`.
- `contrib/pq/sweep-to-pq.ps1` now fails closed when confidential UTXOs are
  present and directs the user to the CT sweep helper first.

## Fuzz harness repair

RCPU disables Bitcoin `MAIN`/`REGTEST`. All fuzz harnesses now select
`RCPUMAIN`/`RCPUREGTEST`; `ConsumeTxDestination` includes the
`ConfidentialKeyHash` alternative. A build-job smoke runs the empty-input
harnesses so a static-initialization abort cannot silently disable them again.

## Included fixes

This release includes the v1.6.10 pq_keyfile heap-overflow, CT zero-change,
GUI amount and genkey no-overwrite fixes, and the v1.6.9 C-1 mempool
revalidation fix.

No consensus rule or activation height is changed. The CT deadline remains:
stop CT at 39988, sunset at 40000.
