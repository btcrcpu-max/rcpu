# Audit response · 2026-12-31

This note records the project review of the AI-assisted read-only audit dated
2026-12-31 (v2.5.0 snapshot).

## M-1 (wallet Lock cleanup) — confirmed and fixed

`CWallet::Lock()` now cleanses and clears both `m_pq_extra_seckeys` and
`m_pq_extra_note_seckeys`, not only index 0. The wallet unit test now unlocks,
creates index 1, locks, and checks that both extra spend and note secrets are
unavailable. Release v2.5.1.

## H-1 (v5 soundness) — partly confirmed, partly overstated

Confirmed:

- One Goldilocks STARK instance is capped at about 2^-64 by the 64-bit field;
  the source comment explicitly says this is not a 128-bit claim.
- FRI soundness, Fiat-Shamir, zero-knowledge and the independence argument for
  the two v5 proofs are not formally established (H-2 remains open).

Not confirmed as stated:

- The v5 verifier checks two proofs with distinct transcript and FRI domains.
  That is parallel repetition, not merely an incidental `AND`; if the two
  proofs are independent, a false statement must pass both, giving a 2^-128
  target. The audit does not demonstrate dependence between the two proofs.
- A prover-chosen mask seed does not reduce a fixed proof's soundness below
  2^-64; retrying a 2^-64 event costs about 2^64 attempts, and both independent
  proofs cost about 2^128. Grinding increases attacker work; it is not an extra
  reduction of the per-proof bound.
- `CommitAmount` output is 256 bits. The input opening space is 120 bits
  (56-bit amount and 64-bit blinding). A generic collision search is not
  2^60; the birthday bound for a 256-bit output is about 2^128, and the
  2^120-sized domain does not force a collision. The 2^60 figure in the report
  is not correct.

`nPQCTV5ActivationHeight` was therefore not changed by this patch. The H-2
formal gap remains an explicit mainnet go/no-go decision; it is not closed by
this note.

## Other findings

- M-2: the usability/fraud vector is real, but adding script hash to the
  commitment or note AAD does not prove that the recipient can decrypt the
  note. The wallet already surfaces unreadable owned outputs. A full fix needs
  a protocol-level proof or a sender-side receipt mechanism.
- M-3: consensus cannot see the witnessScript behind a P2WSH output, so it
  cannot generally reject all ECDSA-only P2WSH outputs at 145120. The wallet
  guard remains; a new output type would be required for a complete consensus
  ban.
- M-4: CT is frozen at height 40000; this is a historical/readability issue.
- M-5: PQ keys remain independent keys; no BIP32 derivation is added here.
- L-1/L-2/L-3 need chain-level evidence before changing consensus semantics.
- L-5 is an unused test-only UTXO set.