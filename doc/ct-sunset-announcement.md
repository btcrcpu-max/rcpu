# CT sunset announcement

> Historical CT notice: the legacy CT migration window is closed and legacy
> confidential balances are frozen at block 40,000. This document is kept for
> design history; it is not current user guidance.

Migration work is closed. Remaining legacy CT outputs are expected to freeze at
the sunset; no further migration campaign or consensus rescue rule is planned.

**Mainnet CT sunset: block 40000. Testnet: 35000. Regtest: 500.**

At and after the sunset block, the consensus rules reject both creating a new
confidential output and spending an old confidential output. There is no
recovery transaction after that point.

## What users must do

1. Before the sunset, move every confidential balance to a transparent Bech32
   `rcpu1...` address.
2. From **sunset-12** onward, stop sending confidential transactions and stop
   giving out `rcpux1...` addresses.
3. Confirm the migration transaction well before the sunset. A transaction
   built at the last moment can be mined after the sunset and become invalid.
4. After migrating, use Bech32 addresses for all new payments.

## Receiving is not protected by the wallet margin

The wallet margin only stops **this wallet** from building CT spends. It does
not stop a third party from sending CT to an old `rcpux1...` address before the
sunset. Such an output is unspendable once the sunset activates. Do not accept
a CT payment close to the sunset, even if the sender claims their wallet is
upgraded.

## RPC

- `getnewaddress` with no address type falls back to Bech32 at the margin.
- An explicit `getnewaddress "" confidential` fails at the margin.
- `getrawchangeaddress` with no address type falls back to Bech32 at the margin.
- `getaddressinfo` reports `confidential_receive_disabled` for a confidential
  destination once the margin is reached.

## No recovery after 40000

Do not wait for a future release to restore confidential funds. The sunset is
a consensus freeze, not a temporary wallet policy.
