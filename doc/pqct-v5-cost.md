# PQ CT v5 candidate cost measurement

Status: **single-host development measurement**, 2026-12-18. This is not the
H-1 target-hardware measurement and does not replace the AI-assisted internal
review, a human cryptography review or an external audit.

## Host and method

- OS: Windows 11 build 26100, MSYS2 MinGW64 build
- CPU identifier: Intel64 Family 6 Model 154 Stepping 3, 12 logical processors
- Build: `-O2`, `--enable-tests`, no GUI; MSYS2 `build-msys2`
- Test: `pqct_stark_proof_tests/v5_cost_measurement`
- The test proves and verifies the same fixture once for v4 and once for v5;
  timings are a single sample and include in-process code only, not JSON-RPC,
  network, mempool or block validation overhead.

## Result

| Metric | v4 `PQCTSTK4` | v5 `PQCTSTK5` | Ratio |
|---|---:|---:|---:|
| Serialized proof | 314,012 B | 633,584 B | 2.02x |
| Prove | 11,078.3 ms | 22,184.6 ms | 2.00x |
| Verify | 44.9 ms | 92.4 ms | 2.06x |

The proof remains below `MAX_PQCT_PROOF_BYTES = 1,000,000`, with about 366 KB
of headroom. The 1 MB consensus cap is therefore still met by the current test
fixture, but larger statements and future parameter changes must be measured
explicitly.

## H-1 implications

- v5 approximately doubles proof generation, verification and serialized bytes.
- The peer budget and block-weight/mempool impact of a ~634 KB proof have not
  been measured under concurrent load.
- A v5 activation should not treat the 1 MB cap as settled headroom until
  worst-case proof sizes for the input/output limits are measured.
- The development host is not the deployment target; production measurements
  still need to cover the actual node/miner hardware and memory peak.
