# RCPU Core v2.5.3

## Mainnet PQ CT v5 activation at 100000

`nPQCTV5ActivationHeight` is set to **100000** on mainnet. This follows the
Route A conditional internal GO recorded by the project owner on 2026-12-31.

This is **conditional internal evidence**, not a formal proof, not a human
cryptography review and not an external audit. The accepted assumptions are:

- random-oracle model for the Fiat-Shamir transcript;
- dual-proof independence / parallel-repetition target;
- FRI list-decoding instantiation;
- residual ZK risk.

Testnet v5 remains at 40000; regtest v5 at 600. Mainnet v4 remains disabled.

## Upgrade deadline before 60000

Nodes running v2.5.1 or earlier still activate v5 at **60000**. v2.5.2 uses
`INT_MAX`; v2.5.3 uses 100000. To avoid a split at 60000, every mainnet node,
miner, pool, exchange, wallet and bridge operator must upgrade to v2.5.3
before height 60000.

PQ multisig remains scheduled at 90000; ECDSA sunset remains 145120.

No other consensus, transaction-format or address-format change.