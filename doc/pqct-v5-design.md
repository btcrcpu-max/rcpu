# PQ CT v5 candidate design: two independent STARK/FRI proofs

Status: **historical proof-format design; superseded by Scheme A**. The current
v5 implementation is described in
[pqct-v5-scheme-a-design.md](pqct-v5-scheme-a-design.md): transaction version 5,
witness-carried proof and transparent withdraw/exit. Testnet is scheduled at
40000 and mainnet v5 at 60000. This document records the earlier v5
proof-format work started after v2.0.11. The current review route remains
**AI-assisted internal review** plus project risk acceptance; no human
cryptography reviewer has independently reviewed it, and an independent external
review is not a current gating requirement.

## Goal

Raise RCPU PQ CT proof soundness from the v4 approximately 64-bit target to
approximately 128-bit without replacing the Goldilocks field, Poseidon2
instance or NTT stack.

v5 is a **proof-format-only upgrade**. It keeps:

- the transaction version 4 wire form, so no new address type is required;
- the 4-lane SHA-256/Poseidon2 commitment format;
- ML-DSA-65 signatures and ML-KEM-768 notes;
- the one-way PQ CT privacy pool and the v4 transaction/address semantics.

This means existing v4-format outputs remain the same UTXOs. Once v5 is
scheduled, those outputs can be spent with a v5 proof; no separate
v4-to-v5 bridge or new address format is required. A future release must set
both `nPQCTActivationHeight` and `nPQCTV5ActivationHeight` consistently for
mainnet, and must still satisfy the mandatory upgrade and fork-rehearsal
requirements.

## Construction

`PQCTSTK5` contains two independent `PQCTSTK4` proof blobs:

1. proof A uses transcript domain `pqct-stark-v5-a` and FRI domain
   `pqct-stark-v5-fri-a`;
2. proof B uses transcript domain `pqct-stark-v5-b` and FRI domain
   `pqct-stark-v5-fri-b`;
3. the two proofs receive independently derived mask/randomizer seeds;
4. each FRI transcript absorbs a digest of its outer STARK transcript, binding
   the FRI query challenge to the statement, context, constraint weights and
   trace/quotient/l commitments.

A false statement must pass both independent 64-bit challenge sets. Under a
parallel-repetition soundness argument, the intended target is the product of
the two v4 bounds, approximately 128-bit. This is a candidate argument, not a
formal proof. The precise Fiat-Shamir composition, FRI terms, masking/zero
knowledge and adversarial strategy still require formal review.

## Proof size and cost

The first implementation test measured a **633,584-byte** `PQCTSTK5` proof
(two serialized v4 proofs plus framing), below the 1,000,000-byte
`MAX_PQCT_PROOF_BYTES` limit. Verification and proof generation roughly double.
The open H-1 cost/DoS measurement must be repeated for v5; the current P2P
budget and block-weight behavior have only been checked against v4.

## Activation semantics

- `nPQCTV5ActivationHeight` is `60000` on mainnet, `40000` on testnet and
  `600` on regtest.
- Regtest sets it to `600` for a local rehearsal: v4 is active at 500, and v5
  becomes mandatory at 600.
- Below the height, PQ CT proof format `PQCTSTK4` is required.
- At and above the height, `PQCTSTK5` is required; v4 proofs are rejected.
- `nPQCTActivationHeight` still gates the PQ CT transaction family.
- Mainnet keeps `nPQCTActivationHeight = INT_MAX`; mainnet v5 is scheduled at
  60000, while testnet v5 is scheduled at 40000.
- Testnet retains its existing v4 history; v5 is scheduled there at 40000.

## Validation and wallet surface

- `ValidatePqctTransaction`, `ValidatePqctCTransaction` and the standalone
  UTXO-set path have an optional `use_v5` parameter.
- `CheckTxInputs` receives `nPQCTV5ActivationHeight`; consensus passes
  `nSpendHeight >= nPQCTV5ActivationHeight` and rejects v4 proof transactions
  after the transition.
- `txmempool` height-change checks include the new height.
- `BuildPqctTransaction` and `CWallet::CreatePqctTransaction` accept an
  optional `use_v5` flag. `sendpqct` chooses v5 when the next block reaches the
  configured height.
- `getpqinfo` exposes `pqct_v5_activation_height` and `pqct_v5_activated`.

## Review and activation gate

- The current route is **AI-assisted internal review** of the
  parallel-repetition composition, FRI parameters, domain separation and
  masking/ZK argument, followed by an explicit project risk acceptance.
- No human cryptography reviewer has independently reviewed the composition.
  An **independent external cryptography review** remains a future improvement
  item and is not assumed to have happened.
- The AI-assisted review must be recorded with scope, date, findings, residual
  risks and the project decision. It is not a human internal review and not a
  third-party audit.
- Public wording must say "AI-assisted internal review", never "human
  reviewer", "internally audited" or "independently audited".

## Open work before any activation

- AI-assisted parallel-repetition soundness and FRI/ZK review is recorded; a
  human cryptography review and independent external review remain open
  improvement items;
- zero-knowledge analysis for the two independent masked instances;
- target-hardware proof-size, CPU, memory, P2P, mempool and block-weight
  measurements (a single-host development sample is in
  [pqct-v5-cost.md](pqct-v5-cost.md));
- wallet/GUI/explorer support and user-facing warnings;
- a testnet activation rehearsal and a separately scheduled consensus release;
- a decision on whether v4 proofs remain accepted for any transition window.
  The current candidate requires v5 at the transition height and does not keep
  a v4 grace period.

The first internal reduction sketch is in
[pqct-v5-soundness-analysis.md](pqct-v5-soundness-analysis.md); the first
single-host cost measurement is in [pqct-v5-cost.md](pqct-v5-cost.md). Neither
is a formal proof or a third-party audit; they are inputs to the internal
review gate. Testnet rehearsal is at height 40000, mainnet v5 at 60000, and
regtest at 600. See [pqct-v5-roadmap.md](pqct-v5-roadmap.md),
[pqct-v5-internal-review.md](pqct-v5-internal-review.md) and
[announcement-v5-template.md](announcement-v5-template.md).
