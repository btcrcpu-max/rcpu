# RCPU Core v1.6.14

## CT sunset GUI warning

The wallet now exposes its known confidential balance through
`interfaces::WalletBalances`. When the GUI tip is above block 39000 and that
balance is non-zero, OverviewPage shows a one-time modal warning per session:

- CT stops at 39988;
- sunset is 40000;
- the sweep cannot use RBF, so it must not be left to the final blocks.

The existing `getbalances` `ct_sunset_warning` and `debug.log` warning remain.

## CT sweep end-to-end coverage

`test/functional/feature_ct_sweep_sendall.py` funds a confidential output and
sendall-sweeps exactly that CT input to a transparent `rcpu1...` address. It is
part of the functional CI gate. This covers the wallet path used by
`contrib/ct/sweep-to-transparent.ps1`.

## Included fixes

This release includes v1.6.13 H-1 coinbase payout warning, v1.6.12 M-1 P2WSH
binding and M-3 pq-tool context, v1.6.11 CT sweep safety/CT warning/fuzz
repair, v1.6.10 pq_keyfile/CT zero-change/GUI/genkey fixes, and the v1.6.9
C-1 mempool revalidation fix.

No consensus rule or activation height is changed. The node wallet still does
not custody PQ keys; H-1's full PQ wallet remains open.
