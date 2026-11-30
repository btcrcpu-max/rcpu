# Upstream Bitcoin Core Security Patch Tracker

Track security patches from Bitcoin Core after v27.0 (RCPU's fork base).
Review quarterly. Update status as patches are backported or assessed.

**Last review**: 2026-11-30 (independent audit of `main` @ `340f14f`)
**Next review due**: 2026-Q1 (2026-02)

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
| CVE-2024-52911 — Script interpreter remote crash (txdata lifetime) | High | 27.1 | **Backported** | `src/validation.cpp:2449` declares `txsdata` before `CCheckQueueControl` (line 2450); reverse destruction order is correct |
| CVE-2024-52919 (part 2) — addrman 32-bit id overflow | Low | 29.0 | **Already fixed** | `src/addrman_impl.h:41` uses `using nid_type = int64_t;` |
| CVE-2025-46597 — 32-bit block-size overflow / maxmempool | Low | 29.1, 30.0 | **Not applicable to x64 builds** | 32-bit only; `-maxmempool` has no cap. RCPU release binaries are x86_64/arm64; add the cap if a 32-bit build is ever shipped |
| CVE-2025-46598 — CPU DoS from unconfirmed tx processing | Low | 30.0 | **Mitigations present** | #32473 `SigHashCache` (`src/script/interpreter.h:251`), #33105 `SpendsWitnessProgram` (`src/policy/policy.cpp:323`, `src/validation.cpp:1094`). #33050 (Tapscript) not re-verified line-by-line |
| CVE-2025-54604 — Disk filling from spoofed self connections | Low | 29.1, 30.0 | **Mitigated** | Log rate limiter: `src/logging.h:93` (`RateLimitEntry`), `src/logging.cpp:417` (`ShouldRateLimit`) |
| CVE-2025-54605 — Disk filling from invalid blocks | Low | 29.1, 30.0 | **Mitigated** | Same log rate limiter |
| CVE-2025-62859 — Block processing stall via witness malleation | Medium | 29.2, 30.0 | **Pending — vulnerable** | `PartiallyDownloadedBlock::FillBlock` still validates with `CheckBlock` and has no `IsBlockMutated` witness check (`src/blockencodings.cpp:180-217`, `src/blockencodings.h:152`); call sites `src/net_processing.cpp:3590`, `:4868`. Fix: PR #32646 |
| CVE-2025-62860 — Inbound Tor peers wrongly get `-whitelist` permissions | Medium | 28.3, 29.2, 30.0 | **Backported** | `src/net.cpp:1729-1737` now computes `inbound_onion` before applying `AddWhitelistPermissionFlags()` and skips address-based whitelisting for onion inbounds. Fix: PR #33395 |
| CVE-2025-62861 — TRUC sibling eviction during reorg | High | 28.3, 29.2, 30.0 | **Not applicable** | RCPU's v3 checks have no sibling-eviction branch (`SingleV3Checks`, `src/validation.cpp:989`, signature in `src/policy/v3_policy.h:53`), and CT v3 txs are exempt (`src/policy/v3_policy.cpp:24-31`, `:84`) |
| CVE-2026-117346 — Undo file overflow under extreme conditions | Low | 29.5, 30.4, 31.2, 32.1 | **Pending — vulnerable (Low)** | File positions are 32-bit: `src/flatfile.h:17` (`unsigned int nPos`), `src/chain.h:171` (`unsigned int nUndoPos`). Impractical on 64-bit; Windows/32-bit fail at 2 GiB. Fix: PR #36669 |
| CVE-2026-117348 — Node stall through duplicate orphan announcements | Medium | 30.5, 31.3, 32.1 | **Not applicable** | The 29.0+ orphan-parent path is absent: the `inv` handler skips wtxids before any orphan lookup (`src/net_processing.cpp:4179`) and does not call `AddChildrenToWorkSet` from `inv` |
| CVE-2026-117349 — Slow unbounded memory growth on paused pre-BIP31 peers | Medium | 29.5, 30.4, 31.2, 32.1 | **Pending — vulnerable** | `fPauseSend` is tracked (`src/net.cpp:1634`, `:3786`) but there is no pause-since timestamp or timeout in `InactivityCheck` (`src/net.cpp:1965-1996`). Growth is slow (2-5 MB/h/peer). Fix: PR #36667 |
| CVE-2026-117350 — Unbounded memory growth via TCP urgent data (non-Linux) | Medium | 29.5, 30.4, 31.2, 32.1 | **Backported** | `src/util/sock.cpp:211-220` now only watches exceptional conditions (`FD_SET(s, &err)`) when `RecvEvent` is requested, so a paused peer cannot bypass backpressure with TCP urgent data. Linux uses `poll()` and was unaffected. Fix: PR #36665 |

Pre-v27.0 advisories disclosed in 2024 (CVE-2024-35202, -52912…-52922,
CVE-2019-25220, CVE-2024-52917/-52918/-52920, CVE-2020-14198, etc.) were
fixed in Bitcoin Core 24.0.1/25.0/25.1/26.0, i.e. before RCPU's v27.0 base,
and are assumed present. CVE-2022-20707 is also pre-fork and backported.

## Pending backports — recommended order

1. **CVE-2025-62859** (Medium, all nodes): block processing can be stalled by
   a compact-block witness-malleation peer. Backport PR #32646 (move the
   `IsBlockMutated` check into `FillBlock`, drop the inline `CheckBlock`, pass
   `segwit_active` from the prev index). Touches `blockencodings.*`,
   `net_processing.cpp`, unit tests and the fuzz harness.
2. **CVE-2026-117349** (Medium, slow): add `m_pause_send_since` and disconnect
   a peer that stays paused for longer than `TIMEOUT_INTERVAL` (PR #36667).
   Careful with the clock type: this tree uses `GetTime<std::chrono::seconds>()`
   in `InactivityCheck`, unlike the upstream `NodeClock` conversion.
3. **CVE-2026-117346** (Low, impractical): 64-bit block/undo file positions
   (PR #36669). Larger refactor; low priority on 64-bit platforms.
4. **CVE-2025-46597** (Low, 32-bit only): add the `-maxmempool` cap if a 32-bit
   build is ever produced.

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
