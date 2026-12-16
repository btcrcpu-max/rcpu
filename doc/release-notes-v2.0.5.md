# RCPU Core v2.0.5

## PQ CT hardening and release gates

This release addresses the code/policy/release-gate findings from the v2.0.4
review. It does **not** close the two accepted research risks:

- **H-1**: the 320,916-byte v4 proof and its verification/economic cost remain
  open. The 1,000,000-byte P2P burst and 32 KiB/s refill remain a byte-based
  throttle, not a measured verification-cost model. Closing this fully requires
  target-hardware measurement and a proof-size/economic design decision.
- **H-2**: the STARK/FRI parameter argument remains a point-check heuristic,
  not a formal FRI soundness/ZK proof. This release adds exact parameter fences
  so a retune cannot silently bypass review, but does not supply the formal
  analysis.

## Changes

- STARK parameters now have exact-value `static_assert` fences in addition to
  the existing rate/query/mask bounds.
- `OP_CHECKPQCSIG` witness-shard counts and the 68-item stack layout are derived
  from ML-DSA sizes and guarded by a static assertion.
- PQ CT v4 standardness is now self-contained: input/output counts, proof size,
  input witness shape, output shape, and weight are all checked in the v4
  branch.
- The orphan pool admits a bounded number (4) of oversized v4 orphans, each up
  to the v4 standard weight, instead of dropping every v4 transaction above the
  ordinary 400,000-weight orphan limit.
- `sweepct` reports `blocks_remaining` and logs the remaining blocks when
  `force` is used. The existing wallet block at the five-day stop height is
  unchanged.
- The release build's consensus gate now runs the PQCT/PQ suites as well as the
  existing CT suites.
- Threat model documentation records the vendored PQClean CLEAN side-channel
  boundary and the already-pinned upstream commits.

## Compatibility

No v4 transaction, STARK proof, consensus rule, activation height, or wallet DB
format changed; no reindex is required. The accepted STARK/FRI and proof-cost
residual risks remain documented.
