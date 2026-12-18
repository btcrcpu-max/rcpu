# PQ CT v5 candidate cost measurement

Status: **development-host and target-host measurements**, 2026-12-18. This
does not replace the AI-assisted internal review, a human cryptography review
or an external audit. Target-host CPU/memory and block-weight results are in
[pqct-v5-target-hardware.md](pqct-v5-target-hardware.md).

## Host and method

- OS: Windows 11 build 26100, MSYS2 MinGW64 build
- CPU identifier: Intel64 Family 6 Model 154 Stepping 3, 12 logical processors
- Build: `-O2`, `--enable-tests`, no GUI; MSYS2 `build-msys2`
- Tests: `pqct_stark_proof_tests/v5_cost_measurement` and
  `pqct_stark_proof_tests/v5_max_shape_proof_size`
- The first test proves and verifies the same fixture once for v4 and once for
  v5; the second uses the protocol maximum of 50 inputs plus 50 outputs.
- Timings are a single sample and include in-process code only, not JSON-RPC,
  network, mempool or block validation overhead.

## Result

| Metric | v4 `PQCTSTK4` | v5 `PQCTSTK5` | Ratio |
|---|---:|---:|---:|
| Serialized proof | 314,012 B | 633,584 B | 2.02x |
| Prove | 11,078.3 ms | 22,184.6 ms | 2.00x |
| Verify | 44.9 ms | 92.4 ms | 2.06x |

The 2-in/2-out fixture proof remains below `MAX_PQCT_PROOF_BYTES = 1,000,000`,
with about 366 KB of headroom. A second test at the 50-input/50-output protocol
maximum measured a **639,856-byte** `PQCTSTK5` proof, leaving about 360 KB of
headroom. The 1 MB consensus cap is therefore still met by the current
worst-case test shape; future parameter changes still need explicit
re-measurement.

## H-1 implications

- v5 approximately doubles proof generation, verification and serialized bytes.
- The peer budget and mempool impact of a ~640 KB proof have not been measured
  under concurrent load.
- The worst-case 50-in/50-out proof size is measured. The Scheme A witness
  candidate measured about 660k–668k weight for a v5 private-transfer
  transaction in regtest, so block weight now permits about 5–6 v5 transactions
  per block. A regtest withdraw transaction with a transparent output measured
  about 651k–656k weight and 163k–164k vsize.
- Target-host CPU/memory is measured; sustained-load memory, P2P and mempool
  behavior remain open.
