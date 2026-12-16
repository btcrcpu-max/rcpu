# PQ CT internal audit — initial review

Status: **internal review only, not complete**. This is not an independent
third-party audit. It does not authorize mainnet activation and does not
establish production privacy.

The project decision is to use internal audit and not to require a paid
external audit. This report records the initial code/test review and the
remaining internal-audit items. The full checklist is in
[pqct-audit-scope.md](pqct-audit-scope.md).

## Artifacts reviewed

- `src/pqct/` proof system, commitment, transaction, address, note and wallet
  key modules;
- `src/pqct/stark_serialize.{h,cpp}` (`PQCTSTK3`);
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
- `PQCTSTK3` rejects duplicate, out-of-order and unused hash-table entries;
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

## Open findings

**Bootstrap status — public deposit path implemented, internal review pending.**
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
script outputs in older transaction versions. These rules require internal
security review before sign-off; they are no longer an activation blocker in
code.

1. **High — The STARK zero-knowledge and soundness argument is not formally
   established (accepted internal residual risk, 2026-12-16).** The masking,
   quotient randomizer, FRI parameters, and security level remain candidate
   choices. The internal review in
   [pqct-stark-soundness-review.md](pqct-stark-soundness-review.md) found no
   direct implementation defect and documents the current ~130-bit point-check
   heuristic, the 1/32 rate, 26 queries, fresh-seed requirement and parameter
   fences. A formal FRI low-degree soundness proof and a formal ZK argument are
   still absent. The project owner explicitly accepted this as an internal
   residual risk on 2026-12-16; this is not a formal proof or an independent
   audit, and the acceptance does not cover the other open findings.
2. **High — Proof size and verification economics are not production-ready
   (accepted internal residual risk, 2026-12-16).** The current `PQCTSTK3`
   proof is 320,916 bytes. The internal review in
   [pqct-proof-size-dos-review.md](pqct-proof-size-dos-review.md) found and
   fixed a P2P proof-budget defect that rejected every full v4 proof (the
   256 KiB burst was below the 320,916-byte proof; the burst is now
   `MAX_PQCT_PROOF_BYTES`). Standardness, block weight, mempool policy, orphan
   handling, verification cost and fee economics remain prototype choices;
   proof aggregation is not implemented. The project owner explicitly accepted
   this as an internal residual risk on 2026-12-16; this is not a production
   DoS/economic review and does not cover the other open findings.
3. **Medium — Wallet transaction/scanning coverage is incomplete.** Basic
   receive note scanning/balance, `depositpqct`, and `sendpqct` build/sign/
   broadcast are implemented. An end-to-end C++ mempool test and a regtest
   functional test (deposit, v4 send/receive, wallet backup/restore) now pass.
   HD derivation, compact address/key-directory work, RPC destination/change
   semantics, and the note/address-format security review remain open.
4. **Medium — Wallet v2 records are forward-only.** Older wallet binaries
   reject the v2 `PQKeyRecord`. Backups and downgrade policy need an explicit
   operational decision.
5. **Medium — Full `make check` is not clean.** Pre-existing failures are
   present on the baseline branch; they must be separated from PQ CT failures
   in release evidence.
6. **Medium — Activation readiness.** Mainnet/testnet heights are 40000/35000
   with regtest 500. The coordinated hard fork needs a node upgrade/release
   plan and a decision on whether the internal audit findings above are
   acceptable before those heights.
7. **Low — Existing ML-DSA test bugs (fixed).** The KAT signed-message split
   and the pre-activation block-height assertion were corrected; the ML-DSA
   PQ spend/activation suite now passes 10 cases.
8. **Low — Proof hash-table canonicality (covered).** The `PQCTSTK3` decoder
   rejects duplicate, out-of-order, and unused table entries; tests exercise
   these cases.

## Internal-audit sign-off

Not signed off. The open High and Medium findings above must be reviewed and
either resolved or explicitly accepted by the project before activation. A
paid external audit is not required by the current project decision, but an
internal sign-off must not be described as an independent audit.
