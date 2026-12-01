# RCPU v1.4.31 audit follow-ups — disposition (2026-12-01)

This records how the v1.4.31 cross-check findings were handled. It is not a
claim that every item is a security vulnerability; several are documentation,
UX or design limitations.

| ID | Disposition in v1.4.32 | Notes |
|---|---|---|
| R-01 RandomX header FULL under `cs_main` | **Accepted risk, documented** | Mechanism confirmed: commitment precheck is forgeable, FULL runs under `cs_main`, and the global budget is 2,000 burst / 100 per second. A single peer cannot sustain it: an invalid header scores 100 points (`DISCOURAGEMENT_THRESHOLD=100`) and is disconnected; validation stops at the first failure. A multi-connection attacker can still create availability pressure because 100 FULL/s exceeds serial `cs_main` throughput (~5/s). No benchmark; moving FULL out of `cs_main` is a future refactor, not a patch change. |
| R-02 POW-02 height/docs | **Docs fixed** | `doc/consensus-params.md` now records that 31,939 has activated; the release notes no longer describe it as "near activation". On-chain height is an operational fact, not a code assertion. |
| R-03 0x01 view-key binding | **Design limitation, documented** | The view key is not cryptographically bound to the spend program, so a payer can be tricked into an output the wallet cannot unblind. The spend key still controls the output; fixing this needs an address-format change. |
| R-04 rangeproof weight | **No code change; report corrected** | CT rangeproofs are non-witness data charged at 4 WU/byte. The prior 780-proof/2-second figure assumed 1 WU/byte; a full block holds ~194 max-length proofs (~1.2 s extrapolated, unmeasured). |
| R-05 oversized proof exception | **Deferred (Low)** | Deserialization throws `std::ios_base::failure`; P2P treats it as a malformed message. No consensus impact; a dedicated rejection reason is diagnostic polish. |
| R-06 / A-02 global 112-byte serialization | **Deferred (long-term)** | Requires a `SerializationParams` refactor; integration initialization is documented. |
| R-07 wallet RBF default | **Docs fixed** | `DEFAULT_WALLET_RBF=false`; explicit `-walletrbf=1` exits with "RBF is not supported." The report's "default 1" was wrong. |
| R-08 `-datacarrier` | **Docs fixed** | Default is false; `-datacarrier=1` exits with "Data carrier is not supported." The report's recommendation to enable it was wrong. |
| R-09 2^57 wallet output cap | **Design/UX, documented** | Kept because the cap also protects the rangeproof `max_value`; splitting large payments is the supported workaround. |
| R-10 Etchash seed recompute | **Deferred (Low)** | Cost is linear in epoch and small today; cache the seed if it becomes measurable. |
| R-11 tracker line drift | **Fixed** | `net.cpp` reference updated to 1733-1740. |
| R-12 ASERT cross-algorithm timestamp | **Design, documented** | ~2.9% target movement bound by MTP/future-time rules; changing it needs a consensus fork. |
| R-13 empty-script fee semantics | **Documented** | v1/v2 empty-script outputs are fee-shaped by design; standard policy already rejects them, so this needs a miner to accept such a transaction. |
| R-14 consensus docs | **Fixed** | chainwork, assumevalid and checkpoints updated to the height-21,000 values / genesis-only checkpoint. |
| R-15 `make check` contradiction | **Fixed** | `INSTALL.md` and `doc/release-process.md` now describe the 16-suite scoped gate; plain `make check` is explicitly not expected to pass. |
| R-16 signing fail-closed wording | **Fixed** | Documentation now matches the explicit `-unsigned` degrade in `release-full.yml`. |
| R-17 SignPath statement | **Unverified, left as-is** | The repository has no CI SignPath reference; the README claim is a policy statement, not proof of the certificate owner. Do not infer certificate provenance from it. |
| R-18 systemd template | **Docs fixed** | Template now warns about root and command-line RPC credentials and points to `-rpcauth`/cookie auth. |
| R-19 secp256k1-zkp provenance | **Open (INFO)** | CHANGELOG says 0.4.1 while zkp generator/rangeproof modules are present; record the upstream commit/tag when the next subtree update lands. |
| R-20 verify-binaries threshold | **Fixed** | `--min-good-sigs < 1` is rejected with `INTEGRITY_FAILURE`; hash checks still run. |
