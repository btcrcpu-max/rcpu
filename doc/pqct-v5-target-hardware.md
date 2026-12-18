# PQ CT v5 target-hardware and H-1 measurement

Status: **single target host, 2026-12-18**. This is an internal measurement,
not an external audit.

## Host

- Target: S1 production Linux host
- CPU: AMD EPYC 7502, 4 vCPU
- Memory: 7.8 GiB RAM + 4 GiB swap
- OS/toolchain: Ubuntu 24.04, g++ 13.3.0
- Source: commit `b9a3c78`
- Build: isolated `/root/rcpu-v5-bench`, `--disable-wallet --without-gui
  --disable-bench --disable-zmq --without-bdb --enable-tests`, `-j2`,
  low-priority `nice -n 19`. The production node was not replaced.

## Prove/verify measurements

Test: `pqct_stark_proof_tests/v5_cost_measurement`, one v4 and one v5 proof of
the same 2-in/2-out fixture.

| Metric | v4 `PQCTSTK4` | v5 `PQCTSTK5` | Ratio |
|---|---:|---:|---:|
| Prove | 13,747.3 ms | 26,031.0 ms | 1.89x |
| Verify | 42.5 ms | 82.4 ms | 1.94x |
| Proof bytes | 314,012 B | 633,584 B | 2.02x |
| Peak RSS (test process) | 367,204 KiB combined | | |

The 50-in/50-out max-shape v5 proof measured **639,856 bytes**, peak RSS
366,704 KiB, and about 26.6 s wall time in the same isolated S1 build.

## Transaction weight and block capacity

Measured from the regtest v5 spend:

| Metric | Value |
|---|---:|
| v5 transaction weight in mempool | 2,583,338 |
| v5 transaction vsize | 645,835 |
| `MAX_STANDARD_PQCT_TX_WEIGHT` | 3,000,000 |
| `MAX_BLOCK_WEIGHT` | 4,000,000 |

The v5 proof is part of the **non-witness** transaction serialization, so its
proof bytes are multiplied by four in transaction weight. A single 633,584-byte
proof therefore produces a 2,583,338-weight transaction. Two such transactions
would exceed the 4,000,000 block weight even before the coinbase. Under the
current format, a block can contain at most one v5 PQ CT transaction.

## H-1 conclusion

- v5 proof generation on target hardware is about 1.9x v4; verification is
  about 1.9x; proof size is about 2.0x.
- Target-host memory peak for the proof test is about 367 MiB, but this is a
  test-process RSS and not a full node/mempool memory measurement.
- The v5 proof format remains within `MAX_PQCT_PROOF_BYTES` and the per-tx
  standard weight limit.
- **Block throughput is the main H-1 issue:** at current block weight, v5
  allows only one PQ CT transaction per block. This needs an explicit project
  decision or a design change (for example, moving proof data to witness,
  changing the proof-size target, or accepting low privacy-transaction
  throughput).
- P2P token-bucket refill under concurrent proof traffic, mempool behavior
  under sustained v5 load, and full-node memory under load remain open.
