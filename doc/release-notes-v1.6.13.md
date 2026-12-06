# RCPU Core v1.6.13

## H-1: ECDSA-only coinbase payout warning

After the ECDSA sunset, P2PKH and P2WPKH outputs remain consensus-legal to
create but cannot be spent: every input must be a PQ witness spend. A miner or
pool that keeps paying coinbase rewards to such an address silently creates
unspendable funds.

`CreateNewBlock` now detects P2PKH/P2WPKH coinbase payout scripts at or after
the ECDSA sunset and:

- writes a `WARNING` line to `debug.log`;
- returns an optional `coinbase_pq_warning` string from `getblocktemplate`.

P2SH and P2WSH are deliberately not flagged because they may be PQ-wrapped;
this is a miner/pool guardrail, not a consensus check.

This release includes v1.6.12's M-1 direct P2WSH binding and M-3 pq-tool
message-context default, plus v1.6.11/v1.6.10/v1.6.9 fixes.

**Still required:** the node wallet does not custody PQ keys. A PQ address
generation, backup and spending workflow remains the long-term H-1 fix.
