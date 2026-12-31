# RCPU Core v2.5.2

## Mainnet PQ CT v5 deferred

Mainnet `nPQCTV5ActivationHeight` is now `INT_MAX` (**not scheduled**). The
previous 60000 schedule is withdrawn. The 2026-12-31 audit review left H-2
open: the dual-proof 2^-128 target depends on an independence argument that is
not formally established, and AIR/FRI soundness remains unproved. Testnet v5
remains at 40000 and regtest at 600.

This is a consensus schedule change. All mainnet nodes, miners, pools and
services must upgrade before height 60000. Nodes running v2.5.1 or older still
activate v5 at 60000. Do not create or accept mainnet v5 transactions; v5 is
testnet/regtest rehearsal only until a new release sets a new height.

## Other changes

- Added the re-unlock assertion to the M-1 wallet test: after `Lock()` and a
  second `Unlock()`, index-1 PQ spend and note secrets must return.
- `doc/audit-response-2026-12-31.md` now records the v5 deferral and the
  L-4/L-6 responses.
- Added `doc/h2-v5-gate-2026-12-24.md` v2.5.2 update.

No transaction-format, address-format or other activation-height change.