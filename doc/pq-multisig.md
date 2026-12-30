# Transparent PQ M-of-N (`OP_CHECKPQMULTISIG`)

## Activation

Mainnet activates `OP_CHECKPQMULTISIG` at height **90000** (testnet 50000,
regtest 600). The opcode is gated by a separate `SCRIPT_VERIFY_PQMULTISIG`
flag; it is not enabled by the height-40000 PQ single-signature flag.

This is H1, a height-based hard fork: older nodes do not know opcode `0xbc`.
Node/operator upgrades must be complete before 90000. The ECDSA sunset remains
145120, so the last spendable ECDSA block is 145119.

## Template and witness

```text
witnessScript = <m> <h1> ... <hn> <n> OP_CHECKPQMULTISIG
hi = SHA256(ML-DSA-65 pubkey_i)
```

- `1 <= m <= n <= 5`, policy/maximum template `m=3, n=5`.
- Each signer contributes 67 witness items:
  - 25 public-key shards: 24 x 80 bytes, final 32 bytes;
  - 42 signature shards: 41 x 80 bytes, final 29 bytes.
- Signer groups are ordered by their hash index in the script (`h1` = 0),
  strictly increasing; duplicate hashes and duplicate keys are rejected.
- The witness stack after removing the script must contain exactly `67*m`
  items. `witnessScript` itself is the final witness item and is not part of
  that `67*m` count.
- The consensus stack parser reads the hash list in reverse pop order and
  normalizes `hashes[0]` to the script's `h1`; implementations must not use the
  raw pop order directly.
- Each signature is independently verified with ML-DSA-65 against the complete
  witnessScript as scriptCode.

## Policy

- `MAX_STANDARD_P2WSH_STACK_ITEMS` remains 100 for general P2WSH.
- The canonical PQ M-of-N template gets a template-specific ceiling of **256**
  witness stack items (excluding witnessScript). 3-of-5 uses 201.
- `MAX_STANDARD_PQ_CHECKS` is raised to 32 and counts **signatures**, not
  opcodes. A canonical M-of-N template contributes `m`; arbitrary scripts
  containing `OP_CHECKPQMULTISIG` are counted conservatively as 5.
- `IsPQWitnessSpendLocal` accepts both the single-signature and M-of-N exact
  templates, so M-of-N remains spendable after the ECDSA sunset.

## RPC

- `createpqmultisig <required> '[pubkey,...]'` builds the witnessScript and
  P2WSH address from ML-DSA-65 public keys.
- `importpqmultisig <witnessScript>` registers the script for spending or
  watch-only monitoring. The script is persisted as `walletpqmultisig`.
- `getpqpubkey [index]` returns a wallet PQ public key for assembling a
  multisig script.
- `walletprocesspsbt` adds per-signer ML-DSA partial signatures in the
  proprietary PSBT unknown field type `0x19` (key: 32-byte pubkey hash; value:
  pubkey || signature), merges them through `combinepsbt`, and builds the final
  witness once `m` valid entries are present. It finalizes even when
  `sign=false`, so a coordinator can finalize a combined PSBT.
- `signrawtransactionwithwallet` can complete a multisig input only when the
  wallet holds at least `m` required keys.

## Limits / not included

- No threshold or aggregate signatures; every signer is verified separately.
- No PQCT (confidential) multisig.
- No timelock/recovery composition in this version.
- No BIP32 derivation for PQ keys; keys are exchanged manually.
- No external audit. This release is based on internal review and internal
  implementation/differential tests; it is not a formal proof.