# PQ CT internal audit scope and activation gates

Status: internal-audit scope document. The project decision is to use an
internal audit and not to require a paid external audit. The internal audit
was completed on 2026-12-16 with explicitly accepted residual risks; see
[pqct-internal-audit.md](pqct-internal-audit.md). No production privacy claim
is made, and this document does not by itself approve a mainnet release.
Internal review is not an independent third-party audit and must not be
described as one.

External paid audit is optional and is not an activation gate for this
project. If an external reviewer is engaged later, this document can serve as
the starting scope. The internal audit findings are in
[pqct-internal-audit.md](pqct-internal-audit.md).

## 1. Scope of the review

This scope covers the RCPU post-quantum confidential transaction (PQ CT)
version-4 family:

- Goldilocks field and Poseidon2 arithmetic used by the PQ CT commitment/AIR;
- the commitment construction and 2^56 amount/fee bounds;
- the candidate zero-knowledge STARK proof (trace AIR, quotient/boundary
  polynomials, transcript, masking, Merkle commitments and FRI);
- the `PQCTSTK3` proof serialization and canonical hash-table decoding;
- ML-KEM-768 note keys, note encryption/decryption, note scanning and the v2
  address/output-script format;
- per-input ML-DSA-65 signatures and transaction-context/proof binding;
- the v4 `CTransaction`, `CheckTransaction`, `CheckTxInputs`, UTXO/fee,
  mempool/policy and activation-height wiring;
- the wallet database v2 `PQKeyRecord` (ML-DSA spend key, ML-KEM note key,
  PQ CT address, v1 loading/upgrade, master-key encryption and lock/unlock);
- the `getpqctaddress`/`getpqinfo` RPC surfaces.

The existing transparent transaction family, legacy CT family, ML-DSA P2WSH
spending, and existing PQ migration schedule are regression scope only. Their
consensus rules are not intended to change.

## 2. Code under review

- `src/pqct/params.h`, `goldilocks.*`, `poseidon2.*`, `commitment.*`,
  `statement.*`, `air.*`, `ntt.*`, `merkle.*`, `transcript.*`, `fri.*`,
  `stark.*`;
- `src/pqct/stark_serialize.{h,cpp}` and `src/pqct/tx_context.*`;
- `src/pqct/transaction.*`, `tx_validation.*`, `utxo.*`, `block.*`,
  `tx_builder.*`, `ctransaction_adapter.*`, `ctransaction_block.*`,
  `ctransaction_wallet.*`;
- `src/pqct/address.*`, `note.*`, `note_key.*`, `note_scan.*`,
  `wallet_key.*`, `wallet_key_file.*`;
- `src/pq/...` ML-DSA-65/ML-KEM-768 wrappers and `pqct_signature.*`;
- `src/primitives/confidential.h`, `src/primitives/transaction.{h,cpp}`,
  `src/consensus/tx_check.cpp`, `src/consensus/tx_verify.{h,cpp}`,
  `src/coins.cpp`, `src/policy/policy.{h,cpp}`, `src/validation.cpp`,
  `src/txmempool.{h,cpp}`, `src/net_processing.cpp`;
- `src/wallet/wallet.{h,cpp}`, `src/wallet/walletdb.cpp`,
  `src/wallet/rpc/pq.cpp`;
- tests under `src/test/pqct_*.cpp`, `src/test/pq_mlkem_tests.cpp`,
  `src/wallet/test/wallet_tests.cpp`.

## 3. Construction and candidate parameters

- Field: Goldilocks `p = 2^64 - 2^32 + 1`.
- Poseidon2: width 8, rate 4, capacity 4, 8 full rounds, 22 partial rounds,
  x^7 S-box, 4 output lanes, domain tag 1, padding 1.
- Amount/fee range: below 2^56; up to 50 inputs and 50 outputs.
- STARK trace: 317 columns, 318 constraints, minimum trace length 128;
  current parameters are extension factor 512, FRI degree factor 16, 26 FRI
  queries, mask degree 128, SHA-256 Merkle/Fiat-Shamir.
- The prover requires a fresh, unpredictable 32-byte randomness seed. Reusing
  a seed reuses masks.
- `PQCTSTK3` deduplicates all 32-byte Merkle/FRI hashes into a canonical
  first-occurrence table. The current serialized proof for the standard test
  instance is 320,916 bytes, down from 381,768 bytes in `PQCTSTK2` and 575,320
  bytes in the earlier parameter setting.

The masking construction is a candidate. The current 26-query setting has a
point-check heuristic of roughly 130 bits for constraint checks; this is not a
formal FRI low-degree soundness proof and must be reviewed.

## 4. Security goals

1. **Soundness**: a malicious prover cannot violate the balance equation,
   amount bounds, commitment relation, or spend-context binding with
   non-negligible probability.
2. **Knowledge/authorization**: an accepted v4 spend is authorized by the
   ML-DSA key committed in the spent output, with signatures binding the
   transaction context and proof hash.
3. **Privacy (candidate)**: transaction amounts and blinding values are not
   recoverable from the STARK transcript/proof beyond the public statement and
   fee, assuming fresh masking randomness.
4. **Note confidentiality/authenticity**: only the holder of the ML-KEM note
   key can decrypt a note; tampering with the commitment, script, ciphertext or
   AEAD associated data fails.
5. **Consensus safety**: v4 is gated by `nPQCTActivationHeight`; legacy and
   non-PQCT transactions cannot carry PQCT commitments, and PQCT transactions
   cannot fall through to legacy/v3 accounting.
6. **Wallet key custody**: the ML-KEM note secret is encrypted with the wallet
   master key, cleared when locked, and restored only after successful unlock.

## 5. Known limitations and open questions

- **Bootstrap path:** v1-v3 explicit outputs to a v4 script are public
  deposits; v4 spends them as public inputs with commitment
  `Commit(amount, 0)`. Wallet support and an end-to-end mempool test exist.
  The deposit amount is public, and the standardness exception needs internal
  review before sign-off.
- No external independent audit of the Goldilocks/Poseidon2/STARK parameters,
  masking, FRI soundness, or zero-knowledge claim has been performed. The
  project gate is an internal audit; it must not be presented as independent
  third-party assurance. The current internal review is
  [pqct-stark-soundness-review.md](pqct-stark-soundness-review.md); it records
  a ~130-bit point-check heuristic and the remaining formal soundness/ZK gaps,
  which the project owner accepted as an internal residual risk on 2026-12-16.
- The proof is too large for production block/transaction use at 320,916 bytes;
  proof aggregation, batching, parameter changes, or a different commitment
  layout may be required. The internal review is
  [pqct-proof-size-dos-review.md](pqct-proof-size-dos-review.md); it records the
  P2P budget fix and the remaining economic/orphan/verification-cost work. The
  project owner accepted the current proof size and remaining economics/DoS
  work as an internal residual risk on 2026-12-16.
- The masking PRG and seed lifecycle are prototype-level; seed reuse destroys
  privacy. The wallet/prover seed lifecycle must be reviewed.
- STARK verification cost and relay policy need a DoS/economic review. The v4
  standard weight limit is 3,000,000 and the P2P proof budget includes the
  proof bytes, but these limits are not validated production policy.
- The note is bound to the output commitment; the chain/transaction context is
  bound through the STARK context digest, not directly in the note AEAD.
- Wallet v2 `PQKeyRecord` is forward-only for wallet binaries: older pre-PQCT
  wallets reject the new record version. Backups and downgrade policy must be
  reviewed.
- Wallet-side transaction building/spending and note scanning through the
  normal wallet path are not integrated yet. HD derivation and compact
  address/key-directory representation remain open.
- The ML-KEM-768/ML-DSA-65 providers are PQClean-derived and have their own
  audit requirements; this scope does not replace that review.

## 6. Reviewer checklist

- [ ] Verify commitment domain separation, canonical decoding, and amount/fee
      bounds, including the no-wrap argument for 50 inputs/outputs.
- [ ] Verify AIR constraints cover all trace columns, public selectors, the
      sentinel/boundary row, prefix accumulator, and quotient relation.
- [ ] Verify the masking construction is zero-knowledge for the claimed
      statement and that the mask degree, trace-length floor, and query reuse
      are sound.
- [ ] Verify the transcript absorbs the statement, context/chain ID, proof
      hash, and all commitments in the intended order.
- [ ] Verify FRI soundness parameters (extension factor, degree factor, query
      count), Merkle domain separation, and all verifier shape limits.
- [ ] Verify `PQCTSTK3` hash-table canonicality: duplicate entries, reference
      order, all-table-entries-used, integer bounds, and trailing-byte checks.
- [ ] Verify ML-KEM note KDF/AAD/commitment binding and decapsulation-failure
      behavior; verify the v2 address/script binding.
- [ ] Verify ML-DSA per-input signature messages bind chain ID, transaction
      context, proof hash, and input index; verify public-key/script checks.
- [ ] Verify `CheckTransaction`/`CheckTxInputs` cannot mix v4 with v1-v3
      accounting; verify activation gating at exactly the scheduled height.
- [ ] Verify v4 fees reach coinbase rewards; verify UTXO serialization and
      spend paths retain the note/commitment safely.
- [ ] Verify mempool, standardness, sigop, script-skip, and P2P proof-budget
      rules do not allow a relay/validation DoS.
- [ ] Verify wallet v2 record loading, v1 upgrade, encryption, lock clearing,
      unlock, and rejection of malformed/encrypted records.
- [ ] Review tests and deterministic vectors; recommend additional negative
      vectors and fuzz targets.

## 7. Test evidence

The current tree has:

- 75 PQ CT unit tests passing, including proof generation/verification,
  `PQCTSTK3` round trips and canonicality, v4 consensus/UTXO integration,
  wallet key files, notes, addresses, and the builder;
- 23 wallet tests passing, including v2 key generation/encryption, v1 record
  upgrade, encrypted DB reload, v4 receive note scanning/balance, v4
  transaction construction, public-deposit creation, and an end-to-end
  public-deposit bootstrap spend broadcast;
- 2 wallet-load, 3 wallet-crypto, and 10 DB tests passing;
- `pq_keyfile_tests` passing for v2/v1 key-file encryption, legacy 200K
  compatibility, and tamper detection;
- `orphanage_tests` passing, including the global and per-peer oversized-v4
  orphan caps;
- 10 ML-DSA PQ spend/activation tests passing (two existing test issues were
  corrected);
- 90 affected legacy transaction/CT/coinbase/blind tests passing;
- a regtest functional test (`wallet_pqct_spend.py`) passing for public
  deposit, v4 send/receive, and wallet backup/restore;
- a successful full MSYS2/MinGW build.

Build/test records are in [pqct-build-verification.md](pqct-build-verification.md).
The full `make check` suite has pre-existing failures that are also present on
the baseline branch; those failures are not a clean gate for this review.

## 8. Activation gates

- Internal review of the items in sections 2-6 is complete as of 2026-12-16
  with explicitly accepted residual risks (High and Medium findings in
  [pqct-internal-audit.md](pqct-internal-audit.md)). This is the project audit
  gate; a paid external audit is not required.
- The public deposit bootstrap path passed internal review, including its
  public-amount semantics, standardness exception, and wallet selection.
- The protocol has a successful full build and targeted test suites. The full
  `make check` baseline is not clean; its pre-existing failures are accepted as
  a residual risk and must be separated explicitly in release evidence.
- Mainnet/testnet activation heights are `40000`/`35000` (regtest `500`) as
  currently parameterized. The internal audit gate is satisfied with accepted
  risks; the release/upgrade plan must still be executed, and heights may be
  moved if it is not ready.
- The activation is a coordinated hard fork; old nodes cannot parse v4 and will
  reject v4 blocks. A release and upgrade plan is required before activation.
- No claim of production privacy or investment safety is made before the
  internal audit signs off. Internal audit sign-off is not a claim of
  independent third-party validation.

## 9. Non-goals

- Approving mainnet activation.
- Full wallet UX, HD derivation, restore workflow, or a compact production
  address encoding.
- Proof aggregation/recursive composition, unless separately scoped.
- Re-auditing the existing transparent/legacy-CT/ML-DSA consensus changes
  beyond regression impact.
- A general zero-knowledge proof system beyond the PQ CT statement.
