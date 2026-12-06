# CT sunset migration

Confidential (`rcpux1...`) outputs are permanently unspendable from block
40000 on mainnet (35000 on testnet). Stop sending and receiving CT at
`sunset - 12`: 39988 on mainnet, 34988 on testnet.

## Sweep

The helper selects only wallet-owned confidential UTXOs and sends them to a
transparent `rcpu1...` address. It is dry-run by default and refuses to build
after the sunset-12 cutoff.

```powershell
pwsh ./contrib/ct/sweep-to-transparent.ps1 `
  -RcpuCli .\rcpu-cli.exe `
  -TransparentAddress rcpu1... `
  -FeeRate 2.0
```

Review the reported input count, total and fee. Broadcast only after that:

```powershell
pwsh ./contrib/ct/sweep-to-transparent.ps1 `
  -RcpuCli .\rcpu-cli.exe `
  -TransparentAddress rcpu1... `
  -FeeRate 2.0 -Broadcast
```

Requirements and limits:

- The wallet must be unlocked and the destination must be transparent;
  confidential destinations are rejected.
- Only `spendable` and `safe` CT UTXOs at `-MinConf` are selected. If an amount
  cannot be unblinded, the tool fails instead of sweeping an unknown value.
- The tool uses `sendall` with the selected CT inputs, so it does not move
  unrelated transparent UTXOs.
- A broadcast transaction still needs to confirm before the sunset. Use a
  competitive fee rate and do not wait for the last blocks.
- After block 40000 there is no recovery path for unmigrated CT outputs.
