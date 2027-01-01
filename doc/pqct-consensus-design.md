# PQ CT final transaction, coinbase, UTXO and activation design

This document fixes the consensus-facing design for RCPU PQ CT version 4. It
builds on the isolated prototype and the measurements in
`doc/pqct-confidential-transactions.md`, and it is the implementation target
for the remaining integration work. The design is a coordinated network
upgrade, not a production privacy claim.

## 1. Invariants

- Transparent (versions 1-2), legacy CT (version 3), and the existing ML-DSA
  P2WSH spend path keep their current semantics and activation heights.
- Version 4 is a new transaction type used only for PQ CT. A version-4
  transaction cannot mix transparent, legacy-CT, or non-PQCT inputs/outputs.
- A version-4 transaction is never a coinbase transaction.
- Existing UTXO-consensus rules (availability, maturity, duplicate inputs,
  locktime/sequence checks, reorg undo) still apply to version-4 inputs.
- The proof, context, and ML-DSA signature bindings remain those of the
  isolated prototype; the wire format changes, not the proof statement.
- The internal audit is complete with explicitly accepted residual risks
  (2026-12-16); mainnet and testnet activation heights remain a release
  decision and must be reviewed/moved if the release plan is not ready.
- Version 4 has **no withdrawal path to transparent outputs** in this design.
  A deposit and every v4 output can only be spent into another v4 output.
  Wallet RPC help carries this warning; users must opt in explicitly.
- The transparent wallet has a legacy index-0 PQ spend key and, since v2.3.0,
  additional on-demand external PQ receive keys. Since v2.4.0 automatic
  transparent and PQCT change allocate a fresh internal index (falling back to
  index 0 while the wallet is locked). New PQ keys are deterministically derived
  from a wallet recovery seed; there is still no standard BIP32 chain derivation,
  mnemonic phrase, watch-only import or pre-generated keypool. See
  `doc/pq-deterministic-key-derivation.md`.

## 2. Version-4 wire format

The final format uses the normal witness transaction structure, with PQCT
fields carried by the existing input/output structures plus two
transaction-level fields.

```text
int32_t nVersion = 4
witness marker + flags (if any input has a witness)
vector<vin>:
  CTxIn
    prevout        : normal COutPoint
    scriptSig      : empty
    nSequence      : normal sequence value
    nValue         : null
    scriptWitness  : [ ML-DSA-65 signature (3309 bytes),
                       ML-DSA-65 public key (1952 bytes) ]
vector<vout>:
  CTxOut
    nValue         : PQCT commitment (prefix 0x0a || 32-byte Goldilocks commitment)
    nNonce         : null
    vchRangeproof  : v1 ML-KEM/AEAD note ciphertext (1133 bytes)
    scriptPubKey   : v2 PQCT output script (spend-key hash + note public key)
vector<unsigned char> vchPqctProof
CAmount nPqctFee
uint32_t nLockTime
```

The proof and fee fields are serialized after the witness stacks and before
`nLockTime`. They are part of the non-witness serialization, so they are
committed by both the txid and the proof context. Input signatures and public
keys are witness data: the txid commits to the proof (which in turn commits to
the output scripts, notes, outpoints, sequence values, fee and chain ID), while
the per-input ML-DSA signatures are checked against the witness public keys.

### Limits and structural rules

- 1-50 inputs and 1-50 outputs, matching the standalone proof limits.
- Every output has a canonical PQCT commitment and a valid v2 PQCT script.
- Every output note is exactly the v1 note ciphertext size.
- Every input witness has exactly two stack elements with the ML-DSA public-key
  and signature sizes above.
- `nPqctFee` is in `[0, 2^56)` and `0 <= nPqctFee <= MAX_MONEY`.
- `vchPqctProof` is non-empty and bounded by `PQCT_MAX_PROOF_BYTES`; the
  consensus transaction-weight limit still applies.
- No version-4 coinbase, no empty `vin`/`vout`, no duplicate inputs, and no
  null previous outpoints.

### Input and output semantics

- `CTxIn.nValue` remains null for version 4. Spent commitments are taken from
  the UTXO set, as with every other input.
- The ML-DSA public key hash must equal the `spend_key_hash` in the spent
  output's v2 script.
- The proof statement takes input commitments from the spent PQCT outputs and
  output commitments from `CTxOut.nValue`.
- The ML-DSA signature message is the existing
  `ComputePqctSignatureHash(context_digest, proof_hash, input_index)` with the
  existing `RCPU-PQCT-TX-v1` context. The chain ID is the genesis block hash.
- `PqctTransaction` remains the internal leaf type used by the standalone
  proof/validator code; node code converts the version-4 `CTransaction` to and
  from that type. The logical context is unchanged:
  `version`, `chain_id`, `lock_time`, input outpoints/sequences, output
  commitment/script/note, and fee.

## 3. Commitment encoding and UTXO state

### Commitment prefix

`CConfidentialValue` gains a PQCT commitment prefix:

- legacy CT commitment prefixes remain `0x08` and `0x09`;
- PQCT uses `0x0a || 32-byte commitment`;
- `IsCommitment()` continues to mean **legacy** CT commitment;
- `IsPqctCommitment()` identifies the new value;
- `IsValid()` accepts explicit, legacy, and PQCT values.

All legacy CT code paths use the legacy predicate. Version-4 code uses the
PQCT predicate. This prevents the CT-sunset and non-CT commitment guards from
misclassifying PQCT outputs.

### UTXO representation

The existing `Coin` shape is retained. A PQCT coin is a `CTxOut` with:

- `nValue` = the PQCT commitment;
- `nNonce` = null;
- `vchRangeproof` = the note ciphertext;
- `scriptPubKey` = the v2 PQCT script.

`TxOutCompression` already persists `nValue`, `nNonce`, `vchRangeproof`, and
the script, so the chainstate does not need a new field or a schema version.
The new value prefix is stored inside the existing value vector. Upgraded
nodes can read old coins and new PQCT coins; older nodes cannot parse PQCT
coins after activation. No reindex is required for upgraded nodes, but the
upgrade is a coordinated hard fork.

The note ciphertext is currently stored in the UTXO because it is part of the
output. This is acceptable for the prototype stage but increases UTXO state;
moving notes out of the UTXO later would be a separate format change and is
not part of this design.

The UTXO `AddCoins` guard must allow version 4 and must continue rejecting
PQCT-valued outputs from non-versions-4 transactions. Spending and undo use
the existing `UpdateCoins`/`Coin` machinery unchanged.

## 4. Validation, fees, and script checks

### `CheckTransaction`

`CheckTransaction` becomes height-independent and accepts version 4
structurally. It performs the cheap version-4 checks in section 2: coinbase
rejection, counts, witness sizes, PQCT commitments, note sizes, PQCT scripts,
proof presence/size, and fee range. It does not verify the STARK proof or
ML-DSA signatures because those depend on spent outputs.

### `CheckTxInputs`

Version 4 is validated in `Consensus::CheckTxInputs` at spend height:

1. reject before `nPQCTActivationHeight`;
2. check input availability and coinbase maturity through the normal coin view;
3. require every spent output to be a PQCT coin (PQCT commitment and v2
   script);
4. convert the `CTransaction` to a `PqctTransaction`, using the witness public
   key/signature pairs and the spent output commitments/scripts;
5. run the existing `ValidatePqctTransaction` with the genesis-block chain ID;
6. return `txfee = nPqctFee` on success.

Version 4 bypasses the legacy CT sunset, PQ legacy-output, ECDSA-sunset, and
non-CT-commitment branches. It uses ML-DSA and the STARK, not Bitcoin script.
`CheckInputScripts` skips version 4 inputs, `AreInputsStandard` and
`IsWitnessStandard` accept version 4, and `GetTransactionSigOpCost` counts zero
script sigops for version 4. The proof verification cost is charged by the
P2P validation budget instead.

The chain ID passed to the proof validator is
`Consensus::Params::hashGenesisBlock`. The builder and the node must derive the
same 32 bytes.

### Fees and coinbase

The fee is the public `nPqctFee` field and is bound by the proof statement.
`ConnectBlock` already accumulates the `txfee` returned by `CheckTxInputs`;
version-4 fees therefore automatically enter `nFees` and the block reward.
The coinbase transaction remains a version-1/version-2 transaction with
explicit outputs. Version-4 transactions cannot be coinbase, and coinbase
reward rules (`CheckCoinbaseOutputsExplicit`, subsidy plus fees) are unchanged.
The miner obtains the same fee from its mempool entry when constructing the
coinbase.

### Standardness and relay

`TX_MAX_STANDARD_VERSION` is raised to 4. Version-4 transactions use a separate
standard-weight limit large enough for the current STARK proof and output
notes (the initial value is 3,000,000 weight, subject to the block weight
limit), and their output scripts are accepted only when they parse as v2 PQCT
scripts with valid commitments/notes. Version-4 input `scriptSig` must be
empty. Existing v1-v3 standardness rules are unchanged.

The P2P validation-budget accounting (`CTProofBytes`) must include the
version-4 proof bytes. Proof verification is the dominant cost of a version-4
transaction and must not bypass the existing per-peer budget.

## 5. Coinbase and reward accounting

- The coinbase remains v1/v2 and explicit. `CheckCoinbaseOutputsExplicit` is
  unchanged.
- `ConnectBlock` adds version-4 `nPqctFee` to `nFees` via `CheckTxInputs`.
- The coinbase may pay at most `GetBlockSubsidy(height) + nFees`.
- No change to subsidy, RandomX/Etchash, block weight, or block header.
- A version-4 transaction with a malformed/forged proof fails `CheckTxInputs`
  before its fee can contribute to the block reward.
- v4 cannot be a coinbase and cannot be used as a transparent/legacy input.

**Bootstrap — public deposits:** v4 alone cannot create its first output
because it requires a PQCT input, cannot be a coinbase, and v1-v3 reject PQCT
commitment outputs. The implemented rule is:

- A v1/v2/v3 transaction may create an explicit output to a v4 PQ CT script
  with a null nonce and an empty note. The output amount is public. Standardness
  allows this explicit v4-script output so it can be relayed.
- A v4 transaction may spend such an explicit output as a public input. The
  validator sets that input's commitment to `Commit(amount, 0)`, and the STARK
  proof binds it to the confidential outputs.
- The deposit can be created by a normal transparent transaction; the wallet's
  `depositpqct`, `getpqctbalance`, `listpqctunspent`, and `sendpqct` support the
  full path. The first conversion reveals its amount; later v4 outputs remain
  confidential.

This removes the bootstrap blocker, but the public deposit rule still requires
internal review before activation.

## 6. Activation

Add `Consensus::Params::nPQCTActivationHeight`, defaulting to `INT_MAX`.
Proposed height schedule:

| Network | PQ activation / CT sunset | PQ CT v4 activation |
|---|---:|---:|
| mainnet | 40000 | not scheduled (`INT_MAX`) |
| testnet | 35000 | 35000 |
| regtest | 500 | 500 |

v2.0.11 keeps the transparent ML-DSA-65 activation at block 40000 but removes
the mainnet v4 schedule because its STARK/FRI soundness is capped at about
64 bits by the Goldilocks field. v4 remains active on testnet/regtest for
history and research; a future 128-bit v5 proof system requires its own
consensus rules and activation height. v2.0.10 and earlier still activate v4
at 40000, so every node must upgrade before that height. Without the upgrade,
a v4 transaction at/after 40000 would split upgraded and legacy nodes. Upgraded
nodes need no reindex because the UTXO record shape is unchanged.

Before activation, version 4 is structurally recognized but rejected by
mempool acceptance and by `ConnectBlock`/`CheckTxInputs`; it never enters the
active chain. Existing v1-v3 rules and heights are not changed.

The internal audit gate is satisfied with explicitly accepted residual risks
(2026-12-16), including the STARK/FRI and proof-size/economics findings. The
heights above remain the planned schedule; they are not a claim that the proof
is production-ready, and the release/upgrade plan must still be executed.

## 7. Wallet integration plan (next phase)

The RCPU wallet already owns a wallet-custodied ML-DSA-65 PQ spend key. PQ CT
will reuse that key as the PQCT spend key and add a wallet-custodied ML-KEM-768
note key:

- extend `PQKeyRecord` with a versioned note-key payload and PQCT receive
  address;
- encrypt the note secret with the wallet master key, like the ML-DSA secret;
- load version-1 records without a note key and allow a later upgrade;
- derive the v2 PQCT address from the existing ML-DSA public key hash and the
  new note public key;
- obtain the same `/wallet` key material for the wallet-side builder and note
  scanner.

The standalone `PqctWalletKey`/key-file prototype remains for tools and tests;
the wallet stores the same logical material through its own record version.
Version 2 `PQKeyRecord` storage, v1 loading/upgrade, master-key encryption,
lock clearing, DB reload, and the `getpqctaddress`/`getpqinfo` RPCs are
implemented. Wallet receive note scanning/balance and `sendpqct` build/sign/
broadcast are implemented, along with `getpqctbalance`, `listpqctunspent`, and
a regtest deposit/send/receive/backup functional test. HD derivation and a
compact key-directory/address representation remain open; the internal audit
accepted these as residual prototype limitations.

## 8. Proof compression and internal audit

Proof size and audit are follow-on work, not prerequisites for fixing this
consensus format. The current PQCTSTK4 proof is 314,012 bytes (down from
381,768 bytes in PQCTSTK2); the version-4 wire format and standardness limit
are designed so the proof can be replaced without changing transaction
semantics. The project's internal audit reviewed:

- the Goldilocks/Poseidon2/STARK parameters, masking argument, FRI soundness,
  and zero-knowledge claim;
- ML-KEM-768, note encryption, context/signature binding, address, and wallet
  key-file formats;
- proof verification DoS economics and the relay/standardness limits;
- whether storing the note ciphertext in the UTXO is acceptable or should
  move to a separate commitment/note store.

The project decision is to rely on internal audit; a paid external audit is
not required. Internal audit is not independent third-party assurance and
must not be described as such. The internal audit completed on 2026-12-16 with
explicitly accepted residual risks for the STARK/FRI formal-proof gap,
proof-size/economics, and remaining prototype limitations; see
[pqct-internal-audit.md](pqct-internal-audit.md).

The reviewer's starting checklist and acceptance gates are in
[pqct-audit-scope.md](pqct-audit-scope.md); initial internal review findings
are in [pqct-internal-audit.md](pqct-internal-audit.md).

## 9. Implementation order

1. version-4 `CConfidentialValue` prefix and `CTransaction` field/serialization
   (landed);
2. node converter and `CheckTransaction` structural checks (landed);
3. `CheckTxInputs`, activation, fee/coinbase, mempool/policy and script-skip
   integration (landed);
4. regtest unit/functional coverage and baseline regression comparison (unit
   and wallet functional coverage landed; activation-boundary/reorg functional
   coverage remains);
5. wallet DB integration and transaction path (key storage/encryption, note
   scan/balance, deposit, send and backup/restore landed; HD/compact address
   work remains);
6. proof compression and audit preparation (PQCTSTK4 hash-table compression
   landed; internal audit completed with accepted residual risks).
