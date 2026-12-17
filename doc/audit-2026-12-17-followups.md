# 2026-12-17 full and incremental audit follow-ups

This note records the disposition of the two 2026-12-17 reports against
v2.0.7: `AUDIT-2026-12-17-full.md` (full audit) and
`RCPU-安全审计报告-v2.0.7-2026-12-17.html` (incremental audit).

## Fixed in v2.0.8

| Finding | Disposition |
|---|---|
| Full H-1 — wallet change stays ECDSA | Fixed. `CreateTransaction` uses the wallet PQ P2WSH script for change by default after PQ activation and forces it at the ECDSA sunset. `getrawchangeaddress` defaults to the PQ address after activation and refuses ECDSA change types at sunset. |
| Full H-2 — PQCT has no withdrawal path | Accepted design constraint; wallet RPC help and the consensus design now state the one-way property explicitly. No consensus withdrawal path was added. |
| Full M-1 — STARK decoder preallocates from attacker count | Fixed. Hash-table, STARK-query, FRI-root, final-layer and FRI-query counts are checked against remaining packet bytes before vector allocation. |
| Full M-2 — rangeproof `max_value` rule ungated | Fixed. The `max_value <= MAX_MONEY` check now starts at `nCTStrictRulesHeight`, preserving pre-strict historical acceptance. |
| Full M-5 — ML-DSA/ML-KEM ignore `randombytes` failure | Fixed in both vendored components; key generation/signing/encapsulation now fail closed. Component READMEs corrected. |
| Full M-6 — plaintext PQ secret copies / unlock rollback | Fixed. `PQKeyRecord` secret fields and spend/note key containers use `secure_allocator`; `GetPQSecret`/`GetPQCTNoteSecret` return secure containers; the master key is assigned only after PQ decryption succeeds. |
| Full L-3 — mempool trigger set misses three heights | Fixed. `nCTStrictRulesHeight`, `nCTActivationHeight`, and `nBanPathAHeight` are now in the block-connection trigger set. |
| Full L-4 — CT sunset wording off by one | Fixed in the announcement, migration guide, and reject messages. |
| Full L-5 — Etchash nonce high-bit ambiguity | Documented: only the low 32 bits of the external 64-bit nonce are used. |
| Incremental N-6 — v2.0.5 CI history | Corrected in `pqct-build-verification.md`. |
| Incremental N-8 — proof format coordination | Added `getblockchaininfo.pqct_proof_format` and a startup log line. The PQCTSTK4 format remains unchanged from v2.0.7. |
| Incremental N-9 — terminal equality test | Added recomputed-root/non-constant-terminal tests and terminal length 31/33 tests. |
| Incremental N-10 — GPG key release asset wording | Corrected `doc/README.md` to point at the repository-root key. |
| Incremental N-11 — final-layer decode bound | `MAX_FRI_FINAL_LAYER` is now derived from the STARK extension/degree ratio. |

## Remaining open

- Full H-2 / incremental H-2: formal FRI soundness and zero-knowledge argument,
  plus external cryptography review. The accepted security target is
  approximately 64-bit, not 128-bit.
- Full H-1 (cost): proof generation/verification time, memory, and the
  byte-based P2P/mempool budget need target-hardware measurement and an
  economic/DoS decision.
- Full M-3 (dual-algorithm re-anchor credit), M-4 (presync continuation PoW
  accounting), L-1 (raw `OP_CHECKPQCSIG` risk), and L-2 (Etchash
  commitment-only acceptance) remain for a future consensus/sync review.
- Full M-1 governance (single maintainer/reviewer), N-4 (per-netgroup orphan
  quota), N-5 (orphan deletion-path tests), and N-7 (independent binary
  signatures) remain open.
- The full-audit H-2 one-way property is by design; it is documented and
  warned about but was not changed in this release.
