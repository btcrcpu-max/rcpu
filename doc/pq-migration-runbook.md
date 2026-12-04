# RCPU PQ migration runbook (transparent UTXOs)

This is a pre-activation runbook, not an automatic wallet migration. It only
covers transparent P2PKH/P2WPKH/P2SH UTXOs. Confidential (CT) UTXOs need the
CT wallet path and are not handled by this script.

## 1. Generate the destination

```powershell
rcpu-pq-tool genkey
```

Store `seckey` offline. The printed `address` is a P2WSH address whose witness
script is:

```text
<SHA256(ml-dsa-65-pubkey)> OP_CHECKPQCSIG
```

## 2. Check the destination

```powershell
rcpu-pq-tool address <pubkey_hex>
```

Both `script` and `address` must match the values produced by `genkey`.

## 3. Sweep transparent UTXOs

Dry run first:

```powershell
.\contrib\pq\sweep-to-pq.ps1 `
  -RcpuCli "C:\path\to\rcpu-cli.exe" `
  -PqAddress "<pq_address>" `
  -FeeRate 1.0 `
  -DryRun
```

Then broadcast:

```powershell
.\contrib\pq\sweep-to-pq.ps1 `
  -RcpuCli "C:\path\to\rcpu-cli.exe" `
  -PqAddress "<pq_address>" `
  -FeeRate 1.0
```

The script spends every `listunspent` UTXO it considers safe and sends the
total minus an estimated fee to the PQ address. It does not create change.

## 4. CT UTXOs

CT outputs must be migrated with the CT wallet before `nCTSunsetHeight`.
This runbook intentionally does not automate that path; using a transparent
sweep on a CT output will fail.

A candidate CT path is to use `send` with the PQ address as an explicit
recipient and a **confidential change address**:

```text
send outputs=[{pq_address: amount}] options={change_address: <confidential change>}
```

The current wallet rejects a confidential input paying only an explicit
recipient when there is no confidential change (`M-3`: "Confidential inputs
cannot pay an explicit recipient without a confidential change output").
That means:

- a partial sweep can work only if it leaves confidential change;
- the final exact sweep of the residual CT change fails closed;
- the residual would freeze at `nCTSunsetHeight`.

Therefore CT migration is **not complete** with the current wallet. Do not
activate mainnet until either:

1. the wallet supports a reviewed exact confidential-input to explicit-PQ
   spend, or
2. the CT sunset is deliberately moved with a reviewed plan.

Do not use `sendct` as a blind exact-sweep command; verify the change path on
regtest first.

## 5. Activation constraints

- regtest: 500 (test only)
- testnet: 35000 (verify the live tip before release)
- mainnet: 40000 (hard deadline; move it if audit/tooling is not ready)
- ECDSA mainnet freeze: 145120

A PQ output can be created before activation, but it cannot be spent until
the PQ activation height.
