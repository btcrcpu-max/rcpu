# PQ CT proof-size and DoS/economic internal review

Status: internal review, 2026-12-16. The proof-size/DoS high finding remains
open; this review records concrete limits, one P2P budget defect that was found
and fixed, and the remaining residual risk.

## Scope

Reviewed:

- `src/pqct/stark_serialize.cpp` - `PQCTSTK3` size and canonical encoding;
- `src/policy/policy.{h,cpp}` - v4 standardness and weight limit;
- `src/net_processing.cpp` - peer proof budget and v4 proof charging;
- `src/validation.cpp`, `src/txmempool.cpp`, `src/txorphanage.cpp` - relay,
  mempool and orphan limits;
- `src/wallet/spend.cpp`, `src/wallet/rpc/spend.cpp` - wallet size checks.

## Current limits

| Item | Value |
|---|---:|
| `PQCTSTK3` proof (current test instance) | 320,916 bytes |
| Protocol proof limit | 1,000,000 bytes |
| v4 standard transaction weight | 3,000,000 |
| Ordinary standard transaction weight | 400,000 |
| Block weight | 4,000,000 |
| P2P proof-budget burst | 1,000,000 bytes (changed in this review) |
| P2P proof-budget refill | 32 KiB/s |

The v4 proof is non-witness data, so 320,916 proof bytes alone contribute
1,283,664 weight. The additional inputs, outputs, notes and signatures put a
normal one-input/two-output v4 transaction above the ordinary 400,000-weight
standard limit; v4 therefore uses its own 3,000,000-weight standardness limit.

## Findings

### P2P proof budget rejected every full v4 proof (fixed)

`CTProofBytes()` charged a v4 transaction's entire `vchPqctProof` against the
per-peer `CT_PROOF_BUDGET_MAX`. That budget was 256 KiB (262,144 bytes), smaller
than the current 320,916-byte proof and much smaller than the protocol maximum.
A peer receiving a normal v4 transaction could therefore have it dropped before
mempool validation because the burst allowance could never hold a whole proof.

The burst allowance is now `MAX_PQCT_PROOF_BYTES` (1,000,000 bytes), with the
same 32 KiB/s refill. This admits one protocol-maximum v4 proof and preserves a
per-peer refill throttle. A compile-time assertion and the proof test require
the current proof to stay within the protocol limit.

### Remaining proof-size/DoS concerns

- The proof remains 320,916 bytes; there is no aggregation, batching or recursive
  composition. A single v4 transaction can consume a large fraction of a block
  and of peer validation work.
- The 3,000,000-weight v4 standardness limit is a prototype policy choice, not a
  production economic limit. A fee-market/relay analysis is still needed.
- `TxOrphanage::AddTx` still applies the ordinary 400,000-weight orphan limit.
  Large v4 transactions whose parent is not yet known are dropped as orphans and
  must be rebroadcast; this is a relay-robustness limitation, not a consensus
  failure.
- The peer proof budget is a byte-based proxy for verification cost. The v4
  STARK verification cost must be measured when parameters or the proof format
  change; 32 KiB/s is not derived from a measured v4 per-byte cost.
- The v4 standard-weight branch skips the ordinary transaction-size check, so
  any future change to the proof serialization or standardness branch must be
  reviewed together with block and package limits.

## Economic note

At 1 sat/vB, a 320,916-byte proof plus overhead is roughly a 350,000-vbyte
transaction, so a relayed v4 transaction needs a substantial absolute fee even
at the minimum feerate. That is a cost, not a security bound: an attacker who is
willing to pay fees can still consume block and peer validation capacity. The
proof-size high finding therefore remains about verification/bandwidth
economics, not just a constant fee.

## Recommendations

1. Measure v4 proof generation/verification cost per transaction and align the
   P2P refill and mempool policy with that measurement.
2. Consider proof aggregation/batching or a smaller proof system before
   production activation; a 320,916-byte per-transaction proof is not a
   production-scale privacy design.
3. Decide whether large v4 orphans should be accepted, dropped, or handled with
   a separate bounded v4 orphan budget.
4. Revisit the 3,000,000-weight limit and minimum relay fee together with the
   proof-size decision.

No proof-size/DoS high finding is closed by this review alone. The P2P budget
defect is fixed and covered by the protocol-limit assertion; the economic and
aggregation risk remains explicitly open.

Project decision (2026-12-16): the project owner accepted the current
320,916-byte proof, the absence of aggregation, and the remaining economic/
DoS review gap as an internal residual risk. This acceptance is not a
production DoS/economic review and does not cover the other open audit
findings.
