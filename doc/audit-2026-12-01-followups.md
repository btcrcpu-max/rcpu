# RCPU v1.4.31/v1.4.32 audit follow-ups — disposition (2026-12-01)

This records how the v1.4.31 cross-check and the v1.4.32 review findings were
handled. It is not a claim that every item is a security vulnerability;
several are documentation, UX or design limitations.

| ID | Disposition | Notes |
|---|---|---|
| R-01 RandomX header FULL under `cs_main` | **Implemented; focused verification passed** | `ProcessNewBlockHeaders` snapshots height/parent time under `cs_main`, runs FULL RandomX/Etchash outside the lock, then repeats parent, failure-status and contextual checks before insertion. A retry covers a parent arriving between phases; direct full-block callers retain their locked FULL path. The global budget remains 2,000 burst / 100 per second. Existing regression coverage rejects unknown-parent and forged connected headers and exercises valid headers through the mining helpers. No deterministic phase-interleaving runtime test or cold/warm-epoch benchmark is claimed. |
| R-02 POW-02 height/docs | **Docs fixed** | `doc/consensus-params.md` now records that the activation height passed but the never-mined branch did **not** trigger on mainnet: both algorithms mined after 21,000, and Etchash resumed at 27,104 after a 14.36h gap. |
| R-03 0x01 view-key binding | **Implemented; focused verification passed** | New wallet-generated addresses use payload 0x02: a 65-byte compact recoverable ECDSA proof binds the view pubkey to the 20-byte spend program. Decoding verifies the proof; legacy 0x00/0x01 addresses retain their wire version and remain decodable, and unbound 0x01 recipients still require GUI confirmation. Both receive-valuation entry points try the spend key and then the derived view key. Tests cover legacy round trips, poisoned v2 proofs/keys, direct Path-B/C unblinding, and an actual v2 receipt/spend flow. This is an address/wallet change, not a consensus/script change; older software cannot decode 0x02. |
| R-04 rangeproof weight | **No code change; report corrected** | CT rangeproofs are non-witness data charged at 4 WU/byte. The prior 780-proof/2-second figure assumed 1 WU/byte; a full block holds ~194 max-length proofs (~1.2 s extrapolated, unmeasured). |
| R-05 oversized proof exception | **Implemented; focused verification passed** | Oversized proofs now throw `RangeproofTooLargeError`, retaining the `std::ios_base::failure` base for existing callers. P2P catches the specific exception, scores 100 points and reports `bad-txns-rangeproof-too-large`. A serialization regression checks the 5,135-byte boundary error and message; no consensus rule changes. |
| R-06 / A-02 global 112-byte serialization | **Documented; structural work remains** | `CBlockHeader` and `CDiskBlockIndex` now share `HasRandomXHeaderField()`, but the chain-layout mirror is still process-global. Atomic access does not make concurrent `SelectParams()` calls safe. Entry points must select parameters before decoding headers; a full `SerializationParams` refactor is not claimed here. |
| R-07 wallet RBF default | **Docs fixed** | `DEFAULT_WALLET_RBF=false`; explicit `-walletrbf=1` exits with "RBF is not supported." The report's "default 1" was wrong. |
| R-08 `-datacarrier` | **Docs fixed** | Default is false; `-datacarrier=1` exits with "Data carrier is not supported." The report's recommendation to enable it was wrong. |
| R-09 2^57 wallet output cap | **Design/UX, documented** | Kept because the cap also protects the rangeproof `max_value`; splitting large payments is the supported workaround. |
| R-10 Etchash seed recompute | **Implemented; focused verification passed** | `SeedForEpoch` now uses a fixed 16-entry direct-mapped mutex-protected cache and resumes from the closest cached lower epoch. Hashing stays outside the mutex; duplicate concurrent computation is harmless and memory remains bounded. Regression coverage checks 65 epochs across eight worker threads against independently iterated Keccak reference values. |
| R-11 tracker line drift | **Fixed** | `net.cpp` reference updated to 1733-1740. |
| R-12 ASERT cross-algorithm timestamp | **Design, documented** | ~2.9% target movement bound by MTP/future-time rules; changing it needs a consensus fork. |
| R-13 empty-script fee semantics | **Documented** | v1/v2 empty-script outputs are fee-shaped by design; standard policy already rejects them, so this needs a miner to accept such a transaction. |
| R-14 consensus docs | **Fixed** | chainwork, assumevalid and checkpoints updated to the height-21,000 values / genesis-only checkpoint. |
| R-15 `make check` contradiction | **Fixed** | `INSTALL.md` and `doc/release-process.md` now describe the 16-suite scoped gate; plain `make check` is explicitly not expected to pass. |
| R-16 signing fail-closed wording | **Fixed** | Documentation now matches the explicit `-unsigned` degrade in `release-full.yml`. |
| R-17 SignPath statement | **Fixed** | README now describes the actual Authenticode/`WINDOWS_SIGNING_CERT` workflow; the unverified SignPath claim was removed. |
| R-18 systemd template | **Fixed** | Template now runs as `rcpu`/`rcpu`, uses `StateDirectory=rcpu`, `/var/lib/rcpu`, and cookie auth in `ExecStop` (no command-line password). |
| R-19 secp256k1-zkp provenance | **Recorded with explicit limits (INFO)** | The core baseline is `bitcoin-core/secp256k1` 0.4.2-dev at `4b2e06f460a513bff630fa60c537d290589049a8` (the post-0.4.1 version-bump commit): its `src/group_impl.h` blob `537be32ff648087763d17887e88301276305b0ba` matches the vendored file, and the vendored `configure.ac` differs by the generator/rangeproof additions. The zkp modules are a separate port with local `zkp_compat.h` adaptations, not a byte-identical zkp upstream snapshot; no exact zkp commit is claimed. A future subtree update should pin the new revision and review the complete local diff. |
| R-20 verify-binaries threshold | **Fixed** | `--min-good-sigs < 1` is rejected with `INTEGRITY_FAILURE`; hash checks still run. |

## Verification

Using the MSVC Release build with the static-runtime RandomX library:

- `test_bitcoin --run_test=key_io_tests,transaction_tests,receive_tests,spend_tests,scriptpubkeyman_tests,tx_verify_tests --log_level=error`: 54 cases passed.
- `test_bitcoin --run_test=dualalgo_tests,pow_tests,validation_block_tests --log_level=error`: 57 cases passed.
- `wallet_confidential.py --timeout-factor=2` passed with the MSVC `bitcoind`, including the v2 receive and actual confidential-input spend flow. Its pre-activation `-ctlegacy` subsection reported the existing runtime skip after the chain reached `nBanPathAHeight`.

These are focused suites, not a claim that the complete unit or functional test suites were run.
