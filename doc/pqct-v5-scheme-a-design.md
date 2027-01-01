# PQ CT v5 Scheme A design

> Superseded: mainnet v5 activation height is 100000. Testnet 40000 / regtest 600 unchanged.
> See doc/pqct-v5-risk-acceptance-2027-01-01.md.

Status: **implementation complete; testnet height 40000, mainnet height 60000;
shipped in v2.1.0 and v2.2.0; red-team hardening in v2.2.1**. This design
supersedes the earlier proof-format-only v5 candidate.

## Scope

Scheme A makes v5 a new transaction format with:

- transaction version **5**;
- the `PQCTSTK5` proof (two independent STARK/FRI instances) carried in the
  **witness**, not the non-witness transaction data;
- two transaction shapes: private transfer and public exit/withdraw;
- transparent output(s) for exit, with the amount public and the output script
  covered by the signed transaction context.

Mainnet v4 remains disabled. Testnet/regtest keep v4 history and use
`nPQCTV5ActivationHeight` for the v5 transition. Testnet v5 is scheduled at
**40000** and mainnet v5 is scheduled at **60000**.

## Proof placement in v5 witness

v5 uses the first input's witness stack as the transaction-level proof carrier:

```text
vin[0].scriptWitness.stack = [ML-DSA signature, ML-DSA public key, PQCTSTK5 proof]
vin[1..].scriptWitness.stack = [ML-DSA signature, ML-DSA public key]
```

The existing v4 witness shape has exactly two items. The third item is a v5-only
rule and is not present in v4 transactions. The proof is a transaction-level
value attached to the first input for serialization simplicity; the validation
layer still treats it as a transaction-level proof.

This gives proof witness weight 1 instead of non-witness weight 4. A 633,584-byte
proof no longer consumes about 2.53M non-witness weight; the 4M block weight can
hold about 5–6 such transactions, subject to actual proof-size measurements.

## Transfer and withdraw shapes

- **Private transfer:** PQCT inputs and PQCT commitment outputs only.
- **Withdraw/exit:** PQCT inputs, optional PQCT change output(s), and one or
  more explicit transparent outputs.

A v5 transaction may carry a type field or use output-shape validation to
distinguish the two. The amount of every transparent output is public. The
output script is included in the transaction context and therefore binds the
proof transcript and ML-DSA signatures.

## Withdraw proof without a new AIR

The existing AIR already accepts public zero-blinding entries:

- a public deposit is a zero-blinding input commitment;
- a transparent withdraw output can be represented as a zero-blinding output
  commitment `CommitAmount(amount, 0)`;
- the verifier reconstructs that commitment from the explicit output amount in
  the v5 transaction;
- the existing balance equation then proves that the transparent output is
  funded by PQCT inputs.

The proof still binds the output amount through the public statement commitment
and binds the output script through `PqctTxContext`/transcript. This avoids
replacing the AIR/STARK while achieving the Scheme A exit semantics. The
withdraw circuit still needs dedicated tests and review. A future version may
add a dedicated AIR for stronger output-type binding if review requires it.

## Version and activation

- `PQCT_VERSION` remains 4 for testnet/regtest history.
- New v5 transaction version is 5.
- `nPQCTV5ActivationHeight` gates the v5 transaction version.
- `nPQCTActivationHeight` still gates the v4 transaction family.
- Mainnet v4 remains `INT_MAX`; mainnet v5 activation is scheduled at 60000.
- Testnet v5 activation is scheduled at 40000.
- Regtest v4 is 500 and the v5 rehearsal is 600.

## Wallet and RPC

- `depositpqct`: transparent → PQCT (existing).
- `sendpqct`: PQCT → PQCT (v5 private transfer).
- `withdrawpqct`: PQCT → transparent PQ address / transparent output, with a
  clear public-amount warning.
- `getpqinfo` and `getblockchaininfo` expose the v5 phase.
- Wallet balance and list RPCs distinguish PQCT notes from transparent outputs.

## Current implementation status

Implemented in the current Scheme A branch:

- transaction version 5;
- proof-in-witness (`vin[0].scriptWitness.stack[2]`) and base proof rejection;
- v5 private-transfer construction, validation and regtest end-to-end test;
- transparent output shape and zero-blinding commitment mapping;
- `withdrawpqct` wallet/RPC and end-to-end regtest withdraw test;
- measured private-transfer weight about 660k–668k and withdraw weight about
  651k–656k (about 5–6 per 4M block);
- `nPQCTV5ActivationHeight` gating, including v5-before-activation rejection and
  v4-after-v5 rejection.

Still open:

- target-hardware cost measurement after withdraw;
- policy hardening and review of transparent-output standardness;
- AI-assisted internal review and project risk acceptance;
- no mainnet activation until the above is complete.
