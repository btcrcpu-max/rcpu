# PQ CT internal audit

Status: **internal audit completed with explicitly accepted residual risks
(2026-12-16)**. This is not an independent third-party audit, not a formal
cryptographic proof, and not a production-privacy or investment-safety claim.
It records the project decision to use internal audit and not require a paid
external audit.

The full checklist is in [pqct-audit-scope.md](pqct-audit-scope.md).

v2.0.1 follow-up (2026-12-16): an external-style review raised the quotient
`Z_T(x)` zero boundary. The current `T=128`, `shift=7` parameters were checked
to be non-zero on every coset point, and explicit prover/verifier guards plus a
regression test were added. No accepted residual risk or consensus rule
changed in v2.0.1.

v2.0.2 follow-up (2026-12-16): the remaining low wallet-key-file findings were
addressed. New key files use 600,000 PBKDF2-HMAC-SHA512 iterations (legacy
200,000 files remain decryptable), and Windows readers reject overly broad
DACL entries. The STARK formal-proof residual risk and the v2 wallet-record
forward-only limitation are unchanged.

v2.0.3 follow-up (2026-12-16): the parallel `pq::pq_keyfile` used by
`rcpu-pq-tool` was brought to the same state: new files use 600,000 PBKDF2
iterations while legacy 200,000 and v1.6.5 files remain readable. The Windows
ACL check was moved into a shared helper, tightened to an owner/current-user/
SYSTEM/Administrators whitelist, and paired with protected private DACLs on
write; object/callback allow ACEs fail closed. No consensus change.

v2.0.4 follow-up (2026-12-16): Windows private DACLs are applied to the
temporary key file before atomic rename, with temp-file cleanup on failure; the
shared ACL header is included in `make dist`; and the token-user buffer uses an
explicitly aligned storage type. The accepted STARK/FRI residual risk and the
read-path TOCTOU/mandatory-label notes remain unchanged.

v2.0.5 follow-up (2026-12-16): exact STARK parameter fences, a self-contained
v4 standardness branch, a bounded four-transaction oversized-v4 orphan budget,
PQCT/PQ suites in the release gate, and sweepct remaining-block reporting were
added. H-1 (proof cost/economics) and H-2 (formal FRI/ZK proof) remain open
accepted research risks; v2.0.5 does not claim to close them.

v2.0.6 follow-up (2026-12-16): oversized v4 orphan slots are now capped at one
per peer as well as four globally, and `orphanage_tests` is part of the CI and
release-gate suite lists. H-1/H-2 remain open.

v2.0.7 follow-up (2026-12-17): the FRI terminal layer is committed in the proof
and all terminal values are checked constant (`PQCTSTK4`); the old 26-of-32
terminal-position gap is closed. The accepted security target is explicitly
about 64-bit, capped by the single Goldilocks batching challenge. H-1 and the
formal H-2 soundness/ZK proof remain open.

v2.0.8 follow-up (2026-12-17): the 2026-12-17 full and incremental audits were
triaged. Fixed: wallet PQ change selection, PQ secret containers and unlock
rollback, ML-DSA/ML-KEM RNG failure paths, STARK decoder remaining-byte bounds,
CT rangeproof height gating, mempool activation triggers, and release/docs
corrections. Remaining: proof-cost/economics measurement, formal FRI/ZK proof,
dual-algo re-anchor credit, presync PoW accounting, per-netgroup orphan quotas,
and single-maintainer governance.

v2.0.10 follow-up (2026-12-17): the v2.0.9 incremental audit's N-12 receive/send
sunset gap is fixed. `getnewaddress` now supports and defaults to PQ after
activation (subject to key availability), rejects ECDSA types at the sunset;
transaction creation rejects ECDSA-only recipients/custom change and excludes
ECDSA inputs at the sunset. N-13 single-key reuse and RPC/default alignment,
N-14 parameter split, N-15 CI note correction, and the N-16/N-17 review
responses are recorded in `audit-2026-12-17-v2.0.9-review.md`.

## Artifacts reviewed

- `src/pqct/` proof system, commitment, transaction, address, note and wallet
  key modules;
- `src/pqct/stark_serialize.{h,cpp}` (`PQCTSTK4`);
- `src/primitives/confidential.h`, `src/primitives/transaction.{h,cpp}`;
- `src/consensus/tx_check.cpp`, `src/consensus/tx_verify.{h,cpp}`;
- `src/coins.cpp`, `src/policy/policy.{h,cpp}`, `src/validation.cpp`,
  `src/txmempool.{h,cpp}`, `src/net_processing.cpp`;
- `src/wallet/wallet.{h,cpp}`, `src/wallet/walletdb.cpp`,
  `src/wallet/rpc/pq.cpp`;
- PQ Clean ML-DSA-65/ML-KEM-768 wrappers and tests.

## Review evidence

The following behavior was checked and is covered by passing tests:

- v4 transactions are structurally validated and cannot be coinbase; v4
  activation is enforced by `CheckTxInputs` against `nPQCTActivationHeight`;
- v4 proof/signature validation receives the spent outputs and the chain ID;
- v4 fees reach `nFees`/coinbase accounting and v4 outputs can be inserted into
  the UTXO cache;
- v4 is skipped by legacy script execution, sigop counting and standard
  witness checks; the P2P proof budget includes the v4 proof bytes;
- legacy CT/transparent paths reject PQCT commitments, and v4 spends cannot
  fall through to legacy accounting;
- `PQCTSTK4` rejects duplicate, out-of-order and unused hash-table entries;
- wallet v1 records load, v2 adds the ML-KEM note key and PQCT address,
  secrets are encrypted with the wallet master key, cleared on lock, restored
  on unlock, and survive encrypted DB reload;
- wallet v4 outputs are recognized as owned, notes are decrypted for balance
  and history, and `sendpqct` constructs a v4 transaction using wallet-owned
  v4 UTXOs;
- a v1-v3 explicit output to a v4 script is accepted as a public deposit, a
  v4 transaction spends it as `Commit(amount, 0)`, and the wallet deposit/
  spend path reaches the mempool in the end-to-end test;
- existing transparent, legacy-CT, blind, wallet, DB and ML-DSA tests were run
  as listed in [pqct-build-verification.md](pqct-build-verification.md).

No direct implementation defect was found in the reviewed consensus gating,
proof-serialization canonicality, or wallet key-record paths during this
initial review; a protocol bootstrap gap was identified and a public deposit
mitigation is now implemented, subject to internal review below. This is not a
cryptographic proof of safety.

## Findings and dispositions

**Bootstrap status — public deposit path implemented and internally reviewed.**
The previously identified gap (v4 could not create its first UTXO) is now
addressed by an explicit public deposit rule:

- a v1/v2/v3 transaction may create an explicit output to a v4 PQ CT script
  with a null nonce and an empty note; standardness permits this relay;
- a v4 transaction may spend that explicit output as a public input. The
  validator binds it with commitment `Commit(amount, 0)`; the STARK proof then
  proves the value relationship to confidential outputs;
- wallet `depositpqct` creates such deposits, wallet selection consumes them,
  and `getpqctbalance`/`listpqctunspent` report them;
- an end-to-end wallet test builds a deposit, spends it in v4, and commits the
  result to the mempool at the regtest activation height.

The deposit amount is public and the policy exception allows explicit v4
script outputs in older transaction versions. These tradeoffs were reviewed
and accepted as part of the project's public-deposit bootstrap design; the
bootstrap blocker is closed in code, subject to the residual-risk scope above.

1. **High — The STARK zero-knowledge and soundness argument is not formally
   established (accepted internal residual risk, 2026-12-16).** The masking,
   quotient randomizer, FRI parameters, and security level remain candidate
   choices. The internal review in
   [pqct-stark-soundness-review.md](pqct-stark-soundness-review.md) found no
   direct implementation defect and documents the current ~64-bit point-check
   heuristic, the 1/32 rate, 26 queries, fresh-seed requirement and parameter
   fences. A formal FRI low-degree soundness proof and a formal ZK argument are
   still absent. The project owner explicitly accepted this as an internal
   residual risk on 2026-12-16; this is not a formal proof or an independent
   audit, and the acceptance does not cover the other open findings.
2. **High — Proof size and verification economics are not production-ready
   (accepted internal residual risk, 2026-12-16).** The current `PQCTSTK4`
   proof is 314,012 bytes. The internal review in
   [pqct-proof-size-dos-review.md](pqct-proof-size-dos-review.md) found and
   fixed a P2P proof-budget defect that rejected every full v4 proof (the
   256 KiB burst was below the 314,012-byte proof; the burst is now
   `MAX_PQCT_PROOF_BYTES`). Standardness, block weight, mempool policy, orphan
   handling, verification cost and fee economics remain prototype choices;
   proof aggregation is not implemented. The project owner explicitly accepted
   this as an internal residual risk on 2026-12-16; this is not a production
   DoS/economic review and does not cover the other open findings.
3. **Medium — Wallet transaction/scanning coverage is incomplete (accepted
   internal residual risk, 2026-12-16).** Basic receive note scanning/balance,
   `depositpqct`, and `sendpqct` build/sign/broadcast are implemented. An
   end-to-end C++ mempool test and a regtest functional test (deposit, v4
   send/receive, wallet backup/restore) pass. HD derivation, compact
   address/key-directory work, RPC destination/change semantics, and the
   note/address-format security review remain outside this audit and are
   accepted as residual limitations for the prototype.
4. **Medium — Wallet v2 records are forward-only (accepted internal residual
   risk, 2026-12-16).** Older wallet binaries reject the v2 `PQKeyRecord`.
   The operational policy is to back up the wallet before enabling PQ CT and
   not to downgrade after the note key has been written; a downgrade-compatible
   record format is not implemented.
5. **Medium — Full `make check` is not clean (accepted internal residual risk,
   2026-12-16).** Pre-existing failures are present on the baseline branch;
   release evidence must separate them from PQ CT failures. They are not
   attributed to PQ CT, and the targeted PQ CT and regression suites pass.
6. **Medium — Activation readiness (accepted internal residual risk,
   2026-12-16).** The original schedule was mainnet/testnet 40000/35000 with
   regtest 500. v2.0.11 supersedes the mainnet v4 schedule: PQ CT v4 is not
   scheduled on mainnet (`INT_MAX`) because its proof system is capped at about
   64-bit, while testnet/regtest retain v4 for history and research. The
   transparent ML-DSA-65 activation and legacy CT sunset remain at 40000.
   The internal audit acceptance does not itself deploy or authorize a mainnet
   release.
7. **Low — Existing ML-DSA test bugs (fixed).** The KAT signed-message split
   and the pre-activation block-height assertion were corrected; the ML-DSA
   PQ spend/activation suite now passes 10 cases.
8. **Low — Proof hash-table canonicality (covered).** The `PQCTSTK4` decoder
   rejects duplicate, out-of-order, and unused table entries; tests exercise
   these cases.

## Internal-audit sign-off

Internally signed off on 2026-12-16 against the internal audit gate. The
project owner explicitly accepted the High and Medium residual risks recorded
above, including the STARK/FRI formal-proof gap, the current 314,012-byte
proof and economic/DoS review gap, the remaining wallet feature gaps, the
forward-only v2 wallet record, the pre-existing `make check` baseline, and the
activation release-readiness work. The bootstrap/conversion gap is closed in
code via the public deposit path.

This sign-off is an internal project decision. It is not an independent
third-party audit, not a formal cryptographic proof, and not a claim of
production privacy or investment safety. A paid external audit is not required
by the current project decision. Activation still requires the release and
node-upgrade plan to be executed; the internal sign-off does not by itself
deploy a mainnet or testnet release.
