# CT sunset migration

> Historical CT notice: the legacy CT migration window is closed and legacy
> confidential balances are frozen at block 40,000. This document is kept for
> design history; it is not current user guidance.

Confidential (`rcpux1...`) outputs are permanently unspendable from block
40000 on mainnet (35000 on testnet). Stop sending and receiving CT at
`sunset - 1440`: 38560 on mainnet, 33560 on testnet. The regtest schedule keeps a 12-block margin so functional tests can exercise CT.

**Complete the migration well before 38560.** The 38560 line is the wallet's
hard failure point, not a usable confirmation window. At five-minute blocks,
38560 to 40000 is five days, and an underfunded sweep cannot be
RBF-bumped or replaced.

## Sweep

The helper selects only wallet-owned confidential UTXOs and sends them to a
transparent `rcpu1...` address. It is dry-run by default and refuses to build
after the sunset-12 cutoff.

```powershell
pwsh ./contrib/ct/sweep-to-transparent.ps1 `
  -RcpuCli .\rcpu-cli.exe `
  -TransparentAddress rcpu1... `
  -FeeRate 20.0
```

Review the reported input count, total and fee. Broadcast only after that:

```powershell
pwsh ./contrib/ct/sweep-to-transparent.ps1 `
  -RcpuCli .\rcpu-cli.exe `
  -TransparentAddress rcpu1... `
  -FeeRate 20.0 -Broadcast
```

Requirements and limits:

- The wallet must be unlocked and the destination must be transparent;
  confidential destinations are rejected.
- Only `spendable` and `safe` CT UTXOs at `-MinConf` are selected. If an amount
  cannot be unblinded, the tool fails instead of sweeping an unknown value.
- The tool uses `sendall` with the selected CT inputs, so it does not move
  unrelated transparent UTXOs.
- RCPU has no RBF and `bumpfee` rejects transactions containing confidential
  outputs. The helper prints the real fee/vsize and enforces a 12-block
  headroom by default. A low-fee broadcast can only wait for confirmation or
  mempool expiry; it cannot be replaced.
- A broadcast transaction still needs to confirm before the sunset. Use a
  competitive fee rate and do not wait for the last blocks.
- At and after block 40000 there is no recovery path for unmigrated CT outputs.
