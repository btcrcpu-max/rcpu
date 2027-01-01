# PQ CT full-build verification

> Superseded: mainnet v5 activation height is 100000. Testnet 40000 / regtest 600 unchanged.
> See doc/pqct-v5-risk-acceptance-2027-01-01.md.

This note records the first full MSYS2/MinGW build and `make check` run of the
`feature/pqct` branch (code at commit `0921b7a`, based on `origin/main`
`85fd059`).

## Environment and configuration

- Windows workspace with the in-repo MSYS2/MinGW-w64 toolchain
- GCC 16.2.0, GNU make, autoconf/automake/libtool
- Boost, libevent, SQLite, BDB 6.2 (`--with-incompatible-bdb`), OpenSSL,
  libsodium
- Tests enabled; wallet enabled with SQLite and BDB; GUI, ZMQ, benchmarks and
  fuzz binary disabled

The build used:

```sh
./autogen.sh
mkdir build-msys2 && cd build-msys2
../configure --build=x86_64-w64-mingw32 --host=x86_64-w64-mingw32 \
  --prefix=/mingw64 --without-gui --disable-bench --disable-zmq \
  --with-incompatible-bdb --enable-tests --disable-fuzz-binary
make -j12
make -j12 check
```

An initial configuration with `--with-boost=/mingw64` generated
`-isystem /mingw64/include`; with GCC 16 this duplicated the compiler's
system include directory and made `#include_next <stdlib.h>` fail. Removing
the explicit Boost path fixed the standard-header lookup. That initial failed
build directory is `build-msys`; the verified build is `build-msys2`.

## Build result

`make -j12` completed with exit code 0 and produced:

- `rcpud.exe`, `rcpu-cli.exe`, `rcpu-pq-tool.exe`, `rcpu-tx.exe`,
  `rcpu-wallet.exe`, `rcpu-util.exe`
- `src/test/test_bitcoin.exe`
- `src/.libs/libbitcoinconsensus.a` and `libbitcoinconsensus-0.dll`

The build log contains nine libtool `ln: failed to create hard link ...
Permission denied` warnings while creating convenience-archive links. The
build still exited successfully and the static archive contains the expected
objects. These warnings should be investigated separately from PQ CT.

## `make check` result

`make check` exited with status 2. Failures were reported in three suites, all
outside the PQ CT code:

- `bloom_tests`: assertion `vTxid.size() != 0` at
  `src/merkleblock.cpp:60` in `merkle_block_2`.
- `coins_tests`: repeated `DynamicMemoryUsage() == ret` mismatches at
  `src/test/coins_tests.cpp:95`.
- `blockfilter_index_tests`: `BuildChain` failed with a RandomX
  proof-of-work error (`hashRandomX=<null>`, missing commitment field).

Because the make-level run stops at failing targets, it did not report the
PQ CT suites. Those suites were run directly in the same full
`test_bitcoin.exe` binary:

```text
Running 71 test cases...
*** No errors detected
```

The run covered `pqct_tests`, `pqct_stark_tests`, `pqct_air_tests`,
`pqct_context_tests`, `pqct_stark_proof_tests`, `pq_mlkem_tests`,
`pqct_note_tests`, `pqct_wallet_tests`, `pqct_address_tests`,
`pqct_builder_tests`, `pqct_tx_validation_tests`, `pqct_primitives_tests`
and `pqct_transaction_tests`.

## Baseline comparison

A detached worktree of `origin/main` (`85fd059`) was configured and built
with the same toolchain and options. Its `make check` failed in the same
three suites with the same assertions. `bloom_tests` and
`blockfilter_index_tests` failed at the same points; `coins_tests` reported
the same memory-usage mismatch assertion.

A further isolated run of `validation_block_tests` hung in
`processnewblock_signals_ordering` on both the feature branch and the
baseline at the 120-second timeout. This suite is part of the project's CI
list but is also not identifiable as a PQ CT regression.

No additional failing suite attributable to the PQ CT changes was observed.
The pre-existing failures and the `validation_block_tests` hang were not
fixed here.

## Logs

- `build-msys2/build.log` - full compile/link log
- `build-msys2/check.log` - make check log
- `build-msys2/src/pqct-full.log` - 71-case PQ CT run in the full binary
- `build-msys2/src/ci-suites.log` - CI-suite run that reached the
  `validation_block_tests` hang
- `rcpu-base-check/build-msys/` - baseline configure/build/check/targeted
  logs (`build.log`, `check.log`, `targeted.log`)

The next step for a green `make check` is to fix the pre-existing
`bloom_tests`, `coins_tests`, `blockfilter_index_tests` and
`validation_block_tests` issues separately; none is part of the PQ CT
implementation boundary.

## Follow-up: field-level v4 and consensus integration

After the field-level `CTransaction` v4 format and the consensus/mempool
integration were added, a full MSYS2/MinGW build again succeeded. The full
test binary passed:

- 73 PQ CT test cases (including the new v4 consensus/UTXO integration case);
- 90 affected legacy transaction, CT validation, coinbase and blind test cases.

The full `make check` suite was not rerun for this follow-up; its pre-existing
failures and the `validation_block_tests` hang are recorded above. The new
targeted logs are:

- `build-msys2/build-consensus-v4b.log` - full build
- `build-msys2/src/pqct-consensus-test.log` - new v4 consensus test
- `build-msys2/src/pqct-v5.log` - 73 PQ CT cases
- `build-msys2/src/regress-v5b.log` - 90 affected legacy cases

## Follow-up: wallet database integration

The wallet database integration (v2 `PQKeyRecord`, ML-KEM note key, v1
loading/upgrade, master-key encryption, lock clearing, and DB reload) was
built successfully. The full `wallet_tests` suite passed 23 cases, including
new PQ CT generation/encryption, v1 record upgrade, encrypted DB reload,
receive note scanning/balance, v4 transaction construction, public-deposit
creation, and an end-to-end public-deposit spend broadcast test. `walletload_tests` (2),
`wallet_crypto_tests` (3), and `db_tests` (10) also passed. The full `make
check` suite was not rerun; its pre-existing failures are recorded above.

Wallet logs:

- `build-msys2/build-wallet-v4b.log` - wallet integration build
- `build-msys2/build-wallet-send3.log` - send/balance RPC build
- `build-msys2/build-pqct-deposit.log` - deposit bootstrap build
- `build-msys2/build-wallet-deposit-test7.log` - deposit transaction test build
- `build-msys2/src/wallet-tests-deposit2-all.log` - 23 wallet tests
- `build-msys2/src/wallet-load.log` - 2 wallet-load tests
- `build-msys2/src/wallet-crypto.log` - 3 wallet-crypto tests
- `build-msys2/src/wallet-db.log` - 10 DB tests

After the public-deposit bootstrap change, the PQ CT suites (`pqct-v9-deposit.log`)
passed 73 cases, the affected legacy suites (`regress-v9-deposit.log`) passed
90 cases, and the ML-DSA suites (`pq-mldsa-v9-deposit.log`) passed 10 cases.
The full `wallet_tests` suite (`wallet-tests-deposit2-all.log`) passed 23 cases.

## Follow-up: PQCTSTK3 proof compression

The STARK proof serializer was changed from `PQCTSTK2` to `PQCTSTK3`, which
deduplicates 32-byte Merkle/FRI hashes in a canonical first-occurrence table
and rejects duplicate, out-of-order, and unused table entries. The full build
succeeded and the serialized proof for the standard test instance dropped from
381,768 bytes to 320,916 bytes. The full PQ CT suite passed 73 cases and the
affected legacy suite passed 90 cases.

Additional logs:

- `build-msys2/build-proof-compress.log` - full build
- `build-msys2/src/proof-compress-test.log` - proof-size measurement and
  canonicality tests
- `build-msys2/src/pqct-v7.log` - 73 PQ CT cases
- `build-msys2/src/regress-v7.log` - 90 affected legacy cases

## Follow-up: existing ML-DSA test corrections

While checking the ML-DSA PQ spend path, 3 failures were found in the
existing ML-DSA test suites. The same 3 failures appeared on the baseline
worktree (`pq-mldsa-baseline.log`). Two were test bugs: the NIST KAT signed
message is `signature || message`, and the regtest activation test treated
height 500 (the activation height) as pre-activation. The KAT split and the
pre-activation block-height assertions were corrected. All 10 ML-DSA PQ
spend/activation tests now pass (`build-msys2/src/pq-mldsa-regression3.log`).
No PQ CT code affected the original failures.

## Follow-up: STARK/FRI review and P2P proof budget

After the STARK/FRI internal review and parameter fences, the
`pqct_stark_tests` and `pqct_stark_proof_tests` suites passed 16 cases. The
proof-size assertion now checks the serialized proof against
`MAX_PQCT_PROOF_BYTES`. The P2P peer proof budget was raised from 256 KiB to
`MAX_PQCT_PROOF_BYTES` (1,000,000 bytes) so a full v4 proof can be received;
the refill remains 32 KiB/s. The v4 end-to-end mempool broadcast test still
passes.

Logs:

- `build-msys2/build-pqct-p2p-budget.log` - rebuild after the budget fix
- `build-msys2/src/pqct-proof-budget-tests.log` - 16 STARK/FRI tests
- `build-msys2/src/wallet-pqct-budget-test.log` - v4 mempool broadcast test

## Follow-up: wallet functional test

A regtest functional test (`wallet_pqct_spend.py`) now covers the public-deposit
bootstrap, v4 send/receive, and wallet backup/restore. It passed after fixing
the wallet change type for raw-script recipients: the default P2TR change was
rejected after PQ activation, so raw-script recipients now force a bech32
(P2WPKH) change output.

Logs:

- `build-msys2/build-deposit-change.log` - rebuild after the change-type fix
- `wallet-pqct-functional-direct4.log` - passing functional test

## Follow-up: v2.0.1 STARK quotient guard

v2.0.1 adds explicit `Z_T(x) != 0` checks to both the STARK prover and verifier
and a regression test for the current `T=128`, `shift=7` coset. The full PQ CT
suite passed 74 cases after the change (`build-msys2/src/pqct-v201.log`), and
the full MSYS2 build succeeded (`build-msys2/build-v201.log`). This is a
security follow-up only: no transaction, proof, consensus, or activation
format changed.

## Follow-up: v2.0.2 wallet key-file hardening

v2.0.2 raises the default PBKDF2-HMAC-SHA512 iteration count to 600,000 while
accepting legacy 200,000-iteration files, and adds a Windows DACL check for
Everyone/Users/Authenticated Users/INTERACTIVE. The PQ CT wallet key-file test
suite passed 9 cases, including a generated legacy 200,000-iteration file, and
the full PQ CT suite passed 75 cases (`build-msys2/src/pqct-v202-full.log`).
The full MSYS2 build succeeded (`build-msys2/build-v202.log`).

## Follow-up: v2.0.3 PQ key-file and shared ACL hardening

v2.0.3 raises the `pq::pq_keyfile` default PBKDF2-HMAC-SHA512 count to 600,000
while keeping legacy 200,000 and v1.6.5 files readable, and shares the Windows
key-file ACL helper between `pq_keyfile` and `pqct` wallet key files. The shared
check uses an owner/current-user/SYSTEM/Administrators whitelist and write
paths set a protected private DACL.

`pq_keyfile_tests` + `pqct_wallet_tests` passed 10 cases
(`build-msys2/src/pq-keyfile-v203.log`), and the full PQ CT suite passed 75
cases (`build-msys2/src/pqct-v203-full.log`). The full MSYS2 build succeeded
(`build-msys2/build-v203.log`).

## Follow-up: v2.0.4 key-file write path and packaging

v2.0.4 applies the Windows private DACL to the temporary key file before atomic
rename, removes the temporary file on ACL failure, and adds
`util/windows_keyfile_acl.h` to `BITCOIN_CORE_H`.

`pq_keyfile_tests` + `pqct_wallet_tests` passed 10 cases
(`build-msys2/src/pq-keyfile-v204.log`), and the full PQ CT suite passed 75
cases (`build-msys2/src/pqct-v204-full.log`). The full MSYS2 build succeeded
(`build-msys2/build-v204.log`). The generated `build-msys2/src/Makefile` lists
the shared header in `BITCOIN_CORE_H`; a local `make dist` attempt stopped
earlier on an unrelated missing `src/secp256k1/src/bench_generator.c`.

## Follow-up: v2.0.5 PQ CT policy and release gates

v2.0.5 adds exact STARK parameter fences, derived OP_CHECKPQCSIG shard
constants, explicit v4 standardness, a bounded four-transaction oversized-v4
orphan budget, PQCT/PQ suites in the release gate, and sweepct remaining-block
output.

`orphanage_tests`, `pq_keyfile_tests` and the PQCT suites passed 78 cases
(`build-msys2/src/pqct-v205.log`), and `tx_verify_tests`/`txvalidation_tests`/
`validation_tests` passed 26 cases (`build-msys2/src/tx-validation-v205.log`).
The full MSYS2 build succeeded (`build-msys2/build-v205.log`). H-1 and H-2
remain open accepted research risks.

Verified v2.0.5 run links:

- Release GUI: https://github.com/btcrcpu-max/rcpu/actions/runs/49834104982
- Release Full: https://github.com/btcrcpu-max/rcpu/actions/runs/49834105136
- Post-release main CI (including the stale Microsoft apt-source fix):
  https://github.com/btcrcpu-max/rcpu/actions/runs/49841216302

The v2.0.5 tag did not have a tag-level CI run; the release jobs and the
subsequent main CI run passed. The stale Microsoft apt-source fix is already
present on main.

## Follow-up: v2.0.6 oversized-v4 orphan fairness

v2.0.6 limits oversized PQ CT v4 orphans to four globally and one per peer,
and adds `orphanage_tests` to the CI and release consensus-gate suite lists.

`orphanage_tests`, `pq_keyfile_tests` and the PQCT suites passed 78 cases
(`build-msys2/src/pqct-v206.log`). The full MSYS2 build succeeded
(`build-msys2/build-v206.log`). H-1/H-2 remain open.

## Follow-up: v2.0.7 FRI terminal-layer commitment

v2.0.7 commits the FRI terminal layer, verifies that every terminal value is
constant, and moves the proof serialization to `PQCTSTK4`. The current test
fixture proof is 314,012 bytes.

The FRI/STARK tests passed 17 cases (including the final-layer and terminal-root
tamper checks), the full PQCT/orphanage/keyfile suite passed 78 cases
(`build-msys2/src/pqct-v207-final.log`), and `tx_verify_tests`/
`txvalidation_tests`/`validation_tests` passed 26 cases
(`build-msys2/src/tx-validation-v207.log`). The MSYS2 build succeeded
(`build-msys2/build-v207d.log`). H-1 and the formal H-2 proof remain open.

## Follow-up: v2.0.8 full-audit fixes

v2.0.8 applies the actionable 2026-12-17 full-audit fixes: PQ change selection,
STARK decoder bounds, CT rangeproof height gating, ML-DSA/ML-KEM randombytes
failure handling, secure PQ secret containers, unlock rollback, mempool trigger
coverage, and documentation/release corrections.

The full MSYS2 build succeeded (`build-msys2/build-v208.log`). Targeted
unit/wallet tests passed 68 cases (`build-msys2/src/audit-unit-v208.log`), the
final broad unit regression suite passed 141 cases
(`build-msys2/src/final-tests-v208.log`), FRI/STARK regression tests passed 18
cases (`build-msys2/src/audit-fri-v208.log`), and the ML-DSA/PQ activation
suites passed 10 cases (`build-msys2/src/pq-mldsa-v208.log`). The PQ wallet
functional tests passed, including `wallet_pqct_spend.py`, `wallet_pq_key.py`,
`wallet_pq_backup_spend.py`, `wallet_pq_spend.py`,
`wallet_pq_spend_encrypted.py`, `wallet_pq_psbt.py`,
`wallet_pq_encrypt_after_key.py`, `feature_pq_input_limit.py`, and
`feature_activation_mempool_revalidation.py`. H-1, the formal H-2 proof, and
the audit items listed as remaining in `release-notes-v2.0.8.md` remain open.

## Follow-up: v2.0.10 N-12 receive/send sunset protection

v2.0.10 adds the PQ receive default, ECDSA-sunset receive/send restrictions,
and the ECDSA-input filter required by the v2.0.9 incremental audit N-12.

The MSYS2 build succeeded (`build-msys2/build-v2010-2.log`) and the broad unit
regression suite passed 141 cases (`build-msys2/src/final-tests-v2010.log`).
The new `wallet_pq_sunset.py` functional test passed, including the receive
default, ECDSA receive/change rejection at height 600, ECDSA recipient
rejection, and a successful PQ-funded PQ payment. The PQ wallet/PQCT
functional batch and the CT wallet suite passed; `wallet_backup_symlink.py`
was skipped on Windows because symlink creation is not permitted. H-1, the
formal H-2 proof, and the audit items listed in `release-notes-v2.0.10.md`
remain open.

## Follow-up: v2.0.11 mainnet v4 activation disabled

v2.0.11 sets mainnet `nPQCTActivationHeight` to `INT_MAX`, keeping the
transparent ML-DSA-65 activation and legacy CT sunset at block 40000. Testnet
and regtest retain v4 for history and research.

The MSYS2 build succeeded (`build-msys2/build-v2011.log`) and the broad unit
regression suite passed 142 cases (`build-msys2/src/final-tests-v2011.log`),
including the new mainnet assertion that PQ CT v4 is not scheduled. The
`wallet_pqct_spend.py`, `wallet_pq_sunset.py`, and `wallet_pq_key.py`
functional tests passed with regtest v4 still active. H-1, the formal H-2
proof, and a future 128-bit v5 proof system remain open.

## v5 proof-format candidate (unscheduled)

The first v5 candidate implements `PQCTSTK5` as two independent `PQCTSTK4`
proofs with separate masks, transcripts and FRI domains, while keeping
transaction version 4, addresses and commitments. The MSYS2 candidate build
succeeded (`build-msys2/build-v5-consensus-3.log`); the v5 proof/builder and
consensus activation tests passed, including the expected 633,584-byte proof
size (`build-msys2/src/v5-consensus-tests.log`). `nPQCTV5ActivationHeight`
is scheduled at 60000 on mainnet, 40000 on testnet, and 600 on regtest.
The `wallet_pqct_v5.py` functional test passed: at height 600 the wallet
switched to a v5 proof, broadcast and confirmed a PQCTSTK5 spend, and the
receiver saw the expected balance. This is a candidate only: the current route
is an AI-assisted internal parallel-repetition/ZK review plus project risk
acceptance; no human cryptography reviewer has independently reviewed it.
Independent external review remains an open improvement item, not a current
gating requirement. No public-network v5 hard fork is scheduled.

The v5 proof test now also checks that reusing the first proof in the second
domain is rejected. A single-host timing run measured v4/v5 proof generation at
11.08 s/22.18 s, verification at 44.9 ms/92.4 ms, and proof sizes 314,012 B /
633,584 B (`build-msys2/src/v5-cost-tests.log`; host and method in
[pqct-v5-cost.md](pqct-v5-cost.md)). A 50-in/50-out max-shape v5 proof measured
639,856 B (`build-msys2/src/v5-max-shape.log`). The internal parallel-repetition reduction
sketch is in [pqct-v5-soundness-analysis.md](pqct-v5-soundness-analysis.md);
neither document is a formal proof or external audit.

The v5 metadata branch adds proof-format reporting: `getblockchaininfo` selects
`PQCTSTK5` when the next block reaches the configured v5 height, startup logging
lists both formats, and `wallet_pqct_v5.py` asserts `PQCTSTK4` before and
`PQCTSTK5` at the regtest rehearsal height. The functional test passed with
these assertions (`build-msys2/func-wallet_pqct_v5_meta.log`).

A target-host measurement on S1 (AMD EPYC 7502, 4 vCPU, 7.8 GiB RAM) measured
v5 proof generation at 26.03 s and verification at 82.4 ms, vs v4 13.75 s and
42.5 ms, with test-process peak RSS about 367 MiB. The regtest v5 transaction
weighed 2,583,338 units, so the current 4,000,000 block weight allows at most
one v5 PQ CT transaction per block. Full details are in
[pqct-v5-target-hardware.md](pqct-v5-target-hardware.md).

The Scheme A branch implements transaction version 5 with the proof in the
first input's witness. `wallet_pqct_v5.py` now asserts version 5, three witness
items on the first input, and a mempool weight below the standard cap; the
regtest run measured about **660k–668k** weight and passed. The relevant PQCT
and `tx_verify` unit suites passed, and the old proof-format-only weight is
retained in [pqct-v5-target-hardware.md](pqct-v5-target-hardware.md) as history.
The withdraw/exit path is now implemented: `withdrawpqct` creates a transparent
output, and the regtest v5 test measured about **651k–656k** weight. The withdraw proof
is the existing AIR with a zero-blinding public output commitment; 49 relevant
PQCT and transaction unit tests passed, as did the end-to-end v5 transaction
test.
