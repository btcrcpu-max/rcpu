# RCPU PQ migration runbook (transparent UTXOs)

**PQ is wallet-custodied in current releases.** The official wallet can create
PQ receive/change keys, send to PQ P2WSH addresses, and spend PQ outputs through
the normal wallet path (`getpqaddress`, `sendtoaddress`). The encrypted key file
produced by `rcpu-pq-tool` remains supported for external or offline signing;
back it up and test recovery before relying on it. The manual sweep script below
is retained for operators who explicitly want the external-key workflow, not
because the wallet lacks PQ spending support.

This is a pre-activation runbook, not an automatic wallet migration. It only
covers transparent P2PKH/P2WPKH/P2SH UTXOs. Confidential (CT) UTXOs need the
CT wallet path and are not handled by this script.

## 1. Generate the encrypted destination key

```powershell
rcpu-pq-tool genkey --keyfile C:\secure\pq-key.json
```

`genkey` (and `rekey --out`) refuse to overwrite an existing key file: move the
old file away first. Overwriting is never done automatically because a typo in
the path would destroy the only copy of a funded key.

`pq-tool sign` now defaults to the message context `RCPU-PQ-MESSAGE-v1`, not
the on-chain transaction context. When signing a transaction sighash for
`OP_CHECKPQCSIG`, pass `RCPU-PQ-TX-v1` explicitly as the final argument. This
prevents a blind signature over an attacker-chosen digest from being reusable
as a transaction signature.

The tool prompts for a password (twice) and prints only the public key and
address. The secret key is written encrypted (AES-256-CBC + HMAC-SHA256,
PBKDF2-HMAC-SHA512) and is never printed or accepted in argv. The MAC covers
the version, KDF parameters, public key, address, salt, IV and ciphertext.

If you created a key file with v1.6.5, migrate it now:

```powershell
rcpu-pq-tool rekey --keyfile C:\secure\pq-key.json --out C:\secure\pq-key-v2.json
```

Verify the address against your backup before and after rekeying.

Back up `pq-key.json` and the password separately. The printed `address` is a
P2WSH address whose witness script is:

```text
<SHA256(ml-dsa-65-pubkey)> OP_CHECKPQCSIG
```

## 2. Check the destination

```powershell
rcpu-pq-tool address <pubkey_hex>
rcpu-pq-tool pubkey --keyfile C:\secure\pq-key.json
```

The `script` and `address` from `address` must match the key file. Losing the
key file or password loses the PQ funds; there is no wallet recovery path.

## 3. Sweep transparent UTXOs

Dry run first:

```powershell
.\contrib\pq\sweep-to-pq.ps1 `
  -RcpuCli "C:\path\to\rcpu-cli.exe" `
  -PqTool "C:\path\to\rcpu-pq-tool.exe" `
  -PqAddress "<pq_address>" `
  -PqKeyFile "C:\secure\pq-key.json" `
  -FeeRate 1.0 `
  -DryRun
```

Then broadcast with `-Broadcast`:

```powershell
.\contrib\pq\sweep-to-pq.ps1 `
  -RcpuCli "C:\path\to\rcpu-cli.exe" `
  -PqTool "C:\path\to\rcpu-pq-tool.exe" `
  -PqAddress "<pq_address>" `
  -PqKeyFile "C:\secure\pq-key.json" `
  -FeeRate 1.0 `
  -Broadcast
```

The script spends every `listunspent` UTXO it considers safe and sends the
total minus an estimated fee to the PQ address. It does not create change.
Pass `-Testnet` to run the same flow against testnet; it is forwarded to both
`rcpu-cli` and `rcpu-pq-tool`.

## 4. CT UTXOs

CT outputs must be migrated with the CT wallet before `nCTSunsetHeight`.
This runbook intentionally does not automate that path; using a transparent
sweep on a CT output will fail.

The current wallet now supports an exact confidential-input to explicit-PQ
spend: it adds a **zero-value confidential change output** to carry the input
blind, so the recipient is not reduced and the Pedersen tally balances. The
regtest wallet test `wallet_confidential.py` covers this path with a bare
explicit recipient; the same explicit-P2WSH path applies to a PQ address.

For a CT sweep:

```text
send outputs=[{pq_address: amount}] options={change_address: <confidential change>}
```

Keep a confidential change address available for partial sweeps. The final
exact sweep creates only the zero-value balancing change. Confirm the PQ
output is explicit P2WSH in the decoded transaction before broadcast.

## 5. Activation constraints

- regtest: 500 (test only)
- testnet: 35000 (verify the live tip before release)
- mainnet: 40000 (hard deadline; move it if the internal audit or tooling is not ready)
- ECDSA mainnet freeze: 145120

A PQ output can be created before activation, but it cannot be spent until
the PQ activation height.
