# Design: moving full-block PoW validation out of `cs_main`

Status: implemented in v1.5.0 for `ProcessNewBlock`; the unsolicited-block PoW
budget was added in v1.5.1 (20 burst / 4 per second; requested/forced blocks
bypass it). Direct `CheckBlock` callers (tests/benchmarks) remain under the lock.

## Problem

`ProcessNewBlock` currently holds `cs_main` while `CheckBlock(fCheckPOW=true)`
runs. For an Etchash block, `CheckProofOfWorkEtchash(POW_VERIFY_FULL)` computes
`HashimotoLight` before comparing `hashRandomX`, so an unsolicited block with a
plausible header can hold the global lock for roughly 1–2 ms (about 100 ms on a
cache miss). R-01 moved the P2P **header** FULL check outside the lock but left
the full-block path unchanged.

## Goals

- Run the expensive RandomX/Etchash FULL computation without holding `cs_main`.
- Preserve all contextual checks and the existing chain reorg semantics.
- Keep `CheckBlock`'s `fChecked` cache thread-safe.
- Bound work for unsolicited blocks before paying for PoW; implemented in
  v1.5.1 as a 20-burst / 4-per-second process-wide bucket.

## Implemented flow

For each block entering `ProcessNewBlock`:

1. **Phase 1 — under `cs_main`:** look up the parent, reject unknown/failed
   parents, run `ContextualCheckBlockHeader(header, ..., pindex_prev)` and
   capture the parent pointer/height.
2. **Phase 2 — without `cs_main`:** run `CheckBlockHeader` with
   `fCheckPOW=true` for the header with the captured height/params. This is a
   pure PoW check and does not touch `CBlock::fChecked`.
3. **Phase 3 — re-acquire `cs_main`:** verify the parent is still present and
   not failed, re-run the contextual check, then call
   `CheckBlock(..., fCheckPOW=false)` and `AcceptBlock(..., pow_already_checked=true)`.

If the parent disappeared or the contextual check changed between phases, the
block is rejected. The caller may retry through the normal download path; this
implementation does not spin inside `ProcessNewBlock`.

## `CBlock::fChecked` and concurrency

`CheckBlock` stores `fChecked` and its failure message in the block object. The
current comment says this is why the whole call must stay under `cs_main`.
Before moving PoW out:

- replace the boolean with an atomic/once state per block, or
- only call `CheckBlock` under `cs_main` and keep the PoW-only phase outside;
  the PoW phase must not write `fChecked` (it is a pure header check).

The second option is the one implemented: phase 2 calls `CheckBlockHeader`
(PoW only), not `CheckBlock`; `CheckBlock` remains under the lock with
`fCheckPOW=false`. `AcceptBlock` is told the PoW was already checked so
`AcceptBlockHeader` does not repeat the FULL hash.

## Block path versus header path

- Do not duplicate the R-01 header budget for the same header twice; pass the
  "PoW already checked" result into `AcceptBlockHeader` so it does not repeat
  the FULL hash.
- `AcceptBlock` for `force_processing` blocks (own mined blocks, compact-block
  reconstruction, requested downloads) follows the same flow.
- The `-checkblock`/regtest/benchmark callers that call `CheckBlock` directly
  keep the locked behavior.

## Tests and rollout

- Unit: invalid `hashRandomX` with a valid header must fail after one PoW
  computation and must not leave `cs_main` held.
- Functional: unsolicited block flood with multiple peers; measure block
  connection latency and `getblockchaininfo` responsiveness.
- Benchmark: cold/warm epoch, light/fast RandomX VM, Etchash cache miss.
- Rollout: one release with the block path behind the existing header-path
  budget; no consensus rule change.
