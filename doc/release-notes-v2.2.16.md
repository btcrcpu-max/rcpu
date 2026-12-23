# RCPU Core v2.2.16

## H-1 Etchash entry gate

v2.2.16 closes the H-1 cold-epoch verification path. No consensus rule or
activation height changes.

### Fix

- After IBD, Etchash cache misses for epochs outside `tip-1 .. tip+2` are
  rejected before any 16 MiB cache generation. This removes the ability to
  force cache builds for arbitrary historical or future epochs from forged
  headers/blocks.
- The active tip epoch is latched when IBD finishes (including a node that
  starts already synced) and on every `ConnectTip`.
- During IBD the gate is open so historical synchronization can still build
  caches. Deep reorgs beyond the retained one-epoch window are not supported.
- Adds a regression test for far-epoch rejection; local 64 related tests pass.

### Remaining

- H-2 v5 STARK independent analysis and 60000 gate.
- M-2 global `g_con_elementsmode`.
- L-2 wallet key-file salt/nonce handling.