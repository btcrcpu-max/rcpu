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
- existing transparent, legacy-CT, blind, wallet, DB and ML-DSA tests were run
  as listed in [pqct-build-verification.md](pqct-build-verification.md).

No direct implementation defect was found in the reviewed consensus gating,
proof-serialization canonicality, or wallet key-record paths during this
initial review, but a critical protocol bootstrap gap was identified below.
This is not a cryptographic proof of safety.

## Open findings

**Critical — There is no v4 bootstrap/conversion path.** Version 4 requires at
least one input, and every spent output must be a PQCT UTXO. Version 4 cannot
be a coinbase, and v1/v2/v3 transactions reject PQCT commitment outputs and
v4 scripts. Consequently, at activation there can be no first v4 UTXO, so no
v4 transaction can ever be created. This must be solved before activation.

The project needs an explicit bootstrap rule. Candidate designs:

1. Add a shield/deposit path that lets a v4-family transaction consume
   transparent or specially designated deposit outputs with public amounts and
   create PQCT outputs. This requires extending the statement/validation and
   script-authorization rules and is the recommended user-facing option.
2. Allow a special v4 coinbase/bootstrap allocation. This raises issuance and
   user-acquisition concerns and does not provide an on-chain conversion path
   for existing holders.
3. Defer activation until a bootstrap mechanism is designed, implemented and
   internally reviewed.

None of these is implemented in the current tree.

1. **High — The STARK zero-knowledge and soundness argument is not formally
   established.** The masking, quotient randomizer, FRI parameters, and
   security level remain candidate choices. The point-check heuristic is not a
   formal FRI low-degree soundness proof. Internal review must either establish
   the required argument or record the accepted residual risk explicitly.
2. **High — Proof size and verification economics are not production-ready.**
   The current `PQCTSTK3` proof is 320,916 bytes. Standardness, block weight,
   mempool policy, and P2P budgets are prototype limits and need a DoS/economic
   review.
3. **Medium — Wallet transaction/scanning coverage is incomplete.** Basic
   receive note scanning/balance and `sendpqct` build/sign/broadcast are
   implemented and an end-to-end mempool broadcast test now passes. A full
   network functional test, HD derivation, backup/restore, compact
   address/key-directory work, and RPC destination/change semantics remain
   open.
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
