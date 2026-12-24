# Confidential Transactions (CT) on RCPU

> Historical CT notice: the legacy CT migration window is closed and legacy
> confidential balances are frozen at block 40,000. This document is kept for
> design history; it is not current user guidance.

This document describes how Confidential Transactions are implemented on the
RCPU mainnet, derived from code in `src/blind.h`, `src/validation.cpp`,
`src/wallet/receive.cpp`, and `src/kernel/chainparams.cpp`.

## Overview

RCPU activates Confidential Transactions (CT) from **genesis (height 0)**.
All non-coinbase transaction outputs use Pedersen commitments to hide amounts,
while coinbase outputs remain in cleartext.

Key source references:

| Component | Source file | Notes |
|-----------|-------------|-------|
| CT activation height | `src/kernel/chainparams.cpp` (`nCTActivationHeight = 0`) | Mainnet and testnet |
| Blinding | `src/blind.h` (`BlindOutput`, `BlindOutputToRecipient`) | Produces commitment + rangeproof |
| Unblinding | `src/blind.h` (`UnblindValue`, `UnblindValueWithKey`) | Recovers amount from commitment |
| Wallet scanning | `src/wallet/receive.cpp` | Wallet scans CT outputs it owns |
| Validation | `src/validation.cpp` (line ~728) | Rejects CT txs before activation height |
| Fee safety | `src/wallet/fees.cpp` | CT safety cap prevents corrupted fee estimates |

## Who can see the amount

| Output | Third party sees amount | Who can unblind |
|--------|-------------------------|-----------------|
| Path A (`0x02`) | yes | any node that rewinds |
| Path B (`0x03`) | no | sender + recipient spend key |
| Path C (`0x04`) | no | sender + recipient spend key (default) |
| Explicit `rcpu1` | yes | everyone |
| Fee / coinbase | yes | everyone (by design) |

## Coinbase and Fees

- **Coinbase outputs are NOT blinded.** Block rewards and fees are paid in
  cleartext, ensuring auditable supply.
- **Coinbase outputs must not be fee-shaped** (explicit value + empty
  `scriptPubKey`). `CheckCoinbaseOutputsExplicit` rejects them so they cannot
  bypass `GetValueOut()` subsidy accounting.
- **Fee outputs** on non-coinbase CT transactions use an explicit value and an
  empty `scriptPubKey`. That script is anyone-can-spend under the interpreter,
  so fee outputs are **never written to the UTXO set** (`CCoinsViewCache::AddCoin`
  skips `IsFee()`). The fee is claimed only via the miner’s coinbase
  (`nFees` + subsidy).
- **Fees are verified** by Pedersen commitment balance (`VerifyAmounts`) plus
  the explicit fee output amount.
- The fee safety cap in `src/wallet/fees.cpp` prevents corrupted fee estimates
  from draining the wallet.

## Range Proofs

- Each blinded output includes a **range proof** (Back-Maxwell / Borromean
  ring signatures in `libsecp256k1-zkp`, **not** Bulletproofs).
- The proof shows the committed amount is in `[0, 2^64)` without revealing
  the value.
- Consensus cap: `MAX_RANGEPROOF_SIZE = 5134` bytes
  (`src/consensus/consensus.h`).
- The rangeproof is stored in `vchRangeproof` on the `CTxOut`.
- Validation rejects empty rangeproofs when CT is active.
- From `nCTStrictRulesHeight` onward, the rangeproof's committed `max_value`
  must be at most `MAX_MONEY` (2.1B RCPU). Before that height historical
  acceptance is preserved for reindex compatibility.

## Wallet CT Output Scanning

The wallet (`src/wallet/receive.cpp`) **automatically scans** its own CT
outputs during block connection and rescan:

1. For each CT output, the wallet attempts `UnblindValue()` using its own
   blinding nonce.
2. If unblinding succeeds, the wallet records the amount and adds the output
   to its balance.
3. If unblinding fails (output belongs to someone else), the output is skipped.

This means:

- Users do **not** need any special configuration to receive CT payments.
- The wallet can scan its own CT outputs without out-of-band communication,
  using the `BlindOutputToRecipient` / `UnblindValueWithKey` flow for
  recipient-key-based unblinding.

## getrawtransaction / Explorer Display

- `getrawtransaction` returns the **confidential value** (Pedersen commitment)
  for blinded outputs, not the plaintext amount.
- Block explorers should display the commitment hash, not a numeric amount.
- The actual amount is only visible to the wallet that owns the output.

## Sending: Path A vs Path B/C vs explicit

Since v1.0.21 the wallet supports two blinding paths. Since **v1.1.5**
the default send path is fail-closed and no longer writes Path A.
Since this release the default for keyed outputs is **Path C**.

- **Path C (confidential, default)**: ECDH with the recipient spend pubkey.
  Ephemeral X coordinate written as a `0x04`-prefixed nonce commitment;
  the rewind nonce is derived with HKDF-SHA256 (see `doc/ct-path-c.md`).
  Only the recipient can unblind. Used for `rcpux1...`.
  A missing key on a Path-C-required output **fails closed**.
- **Path B (confidential, historical)**: ECDH with the recipient spend pubkey;
  the ephemeral key is written as a `0x03`-prefixed compressed pubkey
  (CopyX32 nonce). Existing Path B UTXOs are still scanned and spendable;
  new sends no longer emit Path B.
- **Explicit plaintext**: bare `rcpu1...` / unresolved pubkey.
  Amount is written in the clear (no `0x02` nonce). This is not
  confidential.
- **Path A (format-only)**: legacy nonce `0x02 || 32-byte nonce`.
  Anyone can rewind the amount. Reachable only with `-ctlegacy=1`.

Wallet rule: if `recipient_keys` is non-empty, every non-fee output
must have a pubkey; change outputs use the wallet's own pubkey (Path C).

## Confidential addresses (`rcpux1...`)

- Encoding/decoding/validation in `src/key_io.cpp` since v1.0.21; on mainnet
  the prefix is `rcpux1` (regtest: `rrcpux1`).
- The sending wallet persists the original confidential address in `mapValue`
  (`vout_addr`), so history/list shows the human-readable address.
- The on-chain output is an ordinary P2WPKH script; confidentiality comes from
  ECDH blinding, not from a new script type (consensus unchanged).
- Payload 0x00 uses the spend key as the view key. Legacy payload 0x01 carries
  an independent view key but no proof of its relationship to the spend key;
  decoding remains compatible, and the sending GUI requires confirmation.
- Payload 0x02 appends a 65-byte compact recoverable ECDSA signature. The spend
  private key signs a domain-separated hash of the 20-byte spend program and
  33-byte view public key. Decoding recovers the spend public key and requires
  its HASH160 to equal the spend program, so replacing either key or the proof
  makes the address invalid. Newly generated confidential addresses use 0x02
  when the wallet has the spend private key. Older software cannot decode 0x02;
  recipients must upgrade before sharing these addresses.

## `-ctlegacy` status (mainnet)

`-ctlegacy=1` is usable on mainnet since v1.0.18, default 0.

With the default (v1.1.5+):

- `rcpux1...` → Path C (`0x04 || X`, HKDF rewind nonce)
- bare `rcpu1...` → explicit plaintext output
- Path A is **not** the automatic fallback
- change outputs use the wallet's own pubkey (Path C)

The Path A *consensus* ban (`nBanPathAHeight`) is **active on
mainnet at height 12748** (v1.1.10). The previously advertised
heights **9,193** and earlier drafts were withdrawn before activation.
Testnet bans Path A from height 0. See `doc/consensus-params.md`.

Path A is not confidential — use it only for compatibility.
