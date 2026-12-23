# RCPU Core v2.2.15

## Etchash cache retention, CT UTXO evidence and guard fixes

v2.2.15 follows v2.2.14. No consensus rule, activation height or CT sunset
change.

### Fixes

- **Etchash cache retention**: prune `<datadir>/etchash_cache` to epochs
  `current-1 .. current+2` on the block-connection prepath. This stops
  attacker-created orphan epochs from growing the cache directory without
  bound.
- **Prefetch lifetime**: capture the datadir path before starting a prefetch
  worker; the worker no longer reads `gArgs` during static teardown.
- **CT evidence**: add `--utxo-replay` to `contrib/ct/scan-ct-sunset.py`. It
  tracks spent outpoints from height 0 and reports unspent legacy 0x08/0x09
  commitment UTXOs. The scanner remains read-only.
- **H-1 status correction**: the cache is still populated on a cold epoch in
  the verification path. H-1 is reduced to once per epoch, not fully closed;
  the entry gate at header/block verification remains open.

### CT scan result (height 38677)

A full S1 replay found:

```text
legacy 0x08/0x09 outputs:       26663
spent:                          23587
still unspent:                   3076
maximum unspent output height:  36691
CT inputs carrying nValue:          0
empty scriptPubKey outputs:         0
```

The wallet `sweepct` path still supports `force=true` until the consensus
sunset at height 40000. After 40000, spending legacy commitments is frozen.

### Not changed

- CT consensus sunset remains 40000; wallet migration cutoff remains 38560.
- H-2 independent audit/differential gate, M-2 global consensus flag, and
  L-2 wallet salt/nonce handling remain open.