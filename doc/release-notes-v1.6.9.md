# RCPU Core v1.6.9

## Critical: mempool revalidation at scheduled consensus heights

v1.6.9 fixes C-1, a node liveness bug at the CT/PQ/ECDSA activation heights.

A transaction accepted under the old rules can become consensus-invalid when
the chain reaches a scheduled height. Previously it stayed in the mempool;
`CreateNewBlock()` included it, `TestBlockValidity()` failed, and standard
`getblocktemplate` stopped returning a template. Miners and pools that rely on
GBT could stop producing blocks.

The same stale entry could also trip the diagnostic
`assert(CheckTxInputs(...))` when `-checkmempool=1` was enabled.

### Fix

- New `CTxMemPool::removeInvalidForHeight()` revalidates the mempool in
  ancestor order and evicts transactions that are no longer consensus-valid,
  including their descendants.
- `ConnectTip` runs this check immediately before the CT sunset, PQ activation
  and ECDSA sunset boundaries.
- No consensus rule, activation height or historical block is changed.
- Existing transactions that remain valid are kept; only invalid entries and
  their descendants are removed.

### Regression coverage

`test/functional/feature_activation_mempool_revalidation.py` covers the
regtest 499 -> 500 boundary, including a stale P2TR output and
`-checkmempool=1`.

### Operator action

All nodes, pools and miners must upgrade before block 40000. CT users must
still migrate confidential balances to a transparent `rcpu1...` address before
the sunset; this release fixes template construction, not the CT deadline.
