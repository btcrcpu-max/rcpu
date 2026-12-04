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

A candidate CT path is to use explicit `sendct` inputs and the PQ address as
the recipient:

```powershell
rcpu-cli sendct `
  '[{"txid":"<ct_txid>","vout":0}]' `
  '{"<pq_address>": 1.0}'
```

Before relying on this, inspect the raw transaction and confirm the PQ output
is explicit P2WSH, not a blinded output. This path has **not** been validated
on a live wallet in this branch; it must be tested on regtest/testnet before
mainnet activation. If the wallet cannot produce an explicit PQ output from a
CT input, do not activate mainnet.

## 5. Activation constraints

- regtest: 500 (test only)
- testnet: 35000 (verify the live tip before release)
- mainnet: 40000 (hard deadline; move it if audit/tooling is not ready)
- ECDSA mainnet freeze: 145120

A PQ output can be created before activation, but it cannot be spent until
the PQ activation height.
