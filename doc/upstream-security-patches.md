# Upstream Bitcoin Core Security Patch Tracker

Track security patches from Bitcoin Core after v27.0 (RCPU's fork base).
Review quarterly. Update status as patches are backported or assessed.

**Last review**: 2026-12-14 (release-guard and CVE audit of `main` @ `adf8fa4`)
**Next review due**: 2027-Q1 (2027-01)

## Status Legend

- **Backported**: patch applied to RCPU with reference to commit
- **Not applicable**: does not affect RCPU (e.g., feature not present)
- **Pending**: not yet evaluated or backported
- **Won't fix**: evaluated and deliberately excluded (with rationale)

## Post-v27.0 advisories (reviewed 2026-11-30)

Severity and fixed versions are taken from the public advisories at
<https://bitcoincore.org/en/security-advisories/>.

| CVE / advisory | Severity | Fixed in Core | RCPU status | Evidence / notes |
|---|---|---|---|---|
| CVE-2024-52911 — Script interpreter remote crash (txdata lifetime) | High | 29.0 | **Backported** | `src/validation.cpp:2449` declares `txsdata` before `CCheckQueueControl` (line 2450); reverse destruction order is correct |
| CVE-2024-52919 (part 2) — addrman 32-bit id overflow | Low | 29.0 | **Already fixed** | `src/addrman_impl.h:41` uses `using nid_type = int64_t;` |
| CVE-2025-46597 — 32-bit block-size overflow / maxmempool | Low | 29.1, 30.0 | **Not applicable to x64 builds** | 32-bit only; `-maxmempool` has no cap. RCPU release binaries are x86_64/arm64; add the cap if a 32-bit build is ever shipped |
| CVE-2025-46598 — CPU DoS from unconfirmed tx processing | Low | 30.0 | **Backported (core)** | #33105 `SpendsWitnessProgram` (`src/policy/policy.cpp:323`, `src/validation.cpp:1094`) and `src/test/transaction_tests.cpp:1034` replace the triple Script execution; #32473 `SigHashCache` is also present (`src/script/interpreter.h`). #33050 relay-policy cleanup is not required for the witness-stripping fix |
| CVE-2025-54604 — Disk filling from spoofed self connections | Low | 29.1, 30.0 | **Mitigated** | Log rate limiter: `src/logging.h:93` (`RateLimitEntry`), `src/logging.cpp:417` (`ShouldRateLimit`) |
| CVE-2025-54605 — Disk filling from invalid blocks | Low | 29.1, 30.0 | **Mitigated** | Same log rate limiter |
| CVE-2025-62859 — Block processing stall via witness malleation | Medium | 29.2, 30.0 | **Backported** | `PartiallyDownloadedBlock::FillBlock` now calls `IsBlockMutated(block, segwit_active)` before returning OK and no longer runs `CheckBlock` (`src/blockencodings.cpp:205-212`, `src/blockencodings.h:137-147`); call sites pass `DeploymentActiveAfter(..., DEPLOYMENT_SEGWIT)` (`src/net_processing.cpp:3590-3594`, `:4857-4859`). Fix: PR #32646 |
| CVE-2025-62860 — Inbound Tor peers wrongly get `-whitelist` permissions | Medium | 28.3, 29.2, 30.0 | **Backported** | `src/net.cpp:1733-1740` now computes `inbound_onion` before applying `AddWhitelistPermissionFlags()` and skips address-based whitelisting for onion inbounds. Fix: PR #33395 |
| CVE-2025-62861 — TRUC sibling eviction during reorg | High | 28.3, 29.2, 30.0 | **Not applicable** | RCPU's v3 checks have no sibling-eviction branch (`SingleV3Checks`, `src/validation.cpp:989`, signature in `src/policy/v3_policy.h:53`), and CT v3 txs are exempt (`src/policy/v3_policy.cpp:24-31`, `:84`) |
| CVE-2026-117346 — Undo file overflow under extreme conditions | Low | 29.5, 30.4, 31.2, 32.1 | **Backported (v1.4.31 partial; complete in v1.4.32)** | Block/undo positions are 64-bit: `FlatFilePos::nPos`, `CBlockIndex::nDataPos/nUndoPos`, `CBlockFileInfo::nSize/nUndoSize`, `BlockInfo::data_pos` (`src/flatfile.h:16-23`, `src/chain.h:51-53`, `:169-172`, `src/interfaces/chain.h:89`); `FileSeek64`/`FileTell64` and `_chsize_s` handle Windows (`src/util/fs_helpers.h:28-55`, `src/util/fs_helpers.cpp:151-158`, `src/flatfile.cpp:47`). **v1.4.31 still used `long ftell()` in `src/node/blockstorage.cpp:759` and `:1053`**, so the Windows 2 GiB failure mode remained; v1.4.32 removes those calls (`pos.nPos += BLOCK_SERIALIZATION_HEADER_SIZE`) and uses `FileTell64()` for `AutoFile` XOR positions (`src/streams.cpp`). Fix: PR #36669 |
| CVE-2026-117348 — Node stall through duplicate orphan announcements | Medium | 30.5, 31.3, 32.1 | **Not applicable** | The 29.0+ orphan-parent path is absent: the `inv` handler skips wtxids before any orphan lookup (`src/net_processing.cpp:4179`) and does not call `AddChildrenToWorkSet` from `inv` |
| CVE-2026-117349 — Slow unbounded memory growth on paused pre-BIP31 peers | Medium | 29.5, 30.4, 31.2, 32.1 | **Backported** | `CNode::m_pause_send_since` is set when `fPauseSend` goes false→true (`src/net.cpp:1634-1638`, `:3805-3810`) and `InactivityCheck` disconnects after `TIMEOUT_INTERVAL` paused (`src/net.cpp:1998-2008`). Fix: PR #36667 |
| CVE-2026-117350 — Unbounded memory growth via TCP urgent data (non-Linux) | Medium | 29.5, 30.4, 31.2, 32.1 | **Backported** | `src/util/sock.cpp:211-220` now only watches exceptional conditions (`FD_SET(s, &err)`) when `RecvEvent` is requested, so a paused peer cannot bypass backpressure with TCP urgent data. Linux uses `poll()` and was unaffected. Fix: PR #36665 |

> **2026-12-01 erratum:** v1.4.31 shipped with an incomplete CVE-2026-117346
> backport — the storage types were widened, but the active block/undo write
> paths still used `long ftell()` and truncated on Windows at 2 GiB. v1.4.32
> removes those calls and completes the backport.

> **2026-12-14 correction:** CVE-2024-52920 ("DoS using huge GETDATA") is
> **not** a post-27.0 issue. The upstream advisory says it was fixed in
> Bitcoin Core 0.20.0. Do not list it as an open item.

Pre-v27.0 advisories disclosed in 2024 (CVE-2024-35202, -52912…-52922,
CVE-2019-25220, CVE-2024-52917/-52918/-52920, CVE-2020-14198, etc.) were
fixed before RCPU's v27.0 base; every listed fixed-in version is at or below
25.1. Examples: CVE-2024-52916 in 0.15.0, CVE-2024-52914 in 0.18.0,
CVE-2024-52920 in 0.20.0, CVE-2024-35202 in 25.0, and CVE-2024-52922 in 25.1.
The earlier text in this file incorrectly grouped these under
24.0.1/25.0/25.1/26.0; the conclusion that 27.0 already contains the fixes was
correct. CVE-2022-20707 is also pre-fork and backported.

## Remaining items

All Medium/High advisories published after v27.0 are now backported or
assessed as not applicable. The only open item is the 32-bit hardening:

- **CVE-2025-46597** (Low, 32-bit only): cap `-maxmempool` at 500 MB and
  `-dbcache` at 1 GiB on 32-bit builds (upstream PR #32530). RCPU ships
  x86_64/arm64 binaries; add this if a 32-bit build is ever produced.
- CVE-2025-46598: #33050 (Tapscript) remains unverified line-by-line; the
  other two mitigations (#32473, #33105) are present.

## Review process

1. Check https://bitcoincore.org/en/security-advisories/ for new advisories
2. Check https://github.com/bitcoin/bitcoin/releases for patch notes
3. For each relevant patch:
   - Determine if the affected code path exists in RCPU
   - If yes, backport and test
   - Update this document with status and commit reference
4. Commit the updated tracker

## References

- [Bitcoin Core security advisories](https://bitcoincore.org/en/security-advisories/)
- [Bitcoin Core releases](https://github.com/bitcoin/bitcoin/releases)
- Independent CVE backport audit of `main` @ `340f14f`, 2026-11-30
