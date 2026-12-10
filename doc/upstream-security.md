# Upstream security backports

Status: **triage started 2026-12-10**. Base: Bitcoin Core 27.0 plus RCPU
changes. This document is the working inventory; it does not claim that every
advisory is fixed.

## Verified

| Advisory | Scope | RCPU status | Evidence |
|---|---|---|---|
| CVE-2024-52911 | Script interpreter use-after-free on invalid blocks | **Backported** | `src/validation.cpp` constructs `txsdata` before `CCheckQueueControl`; `test/lint/lint-cve-52911-connectblock.sh` |
| CVE-2024-52919 | Addrman 32-bit id overflow / addr spam | **Backported** | `src/addrman_impl.h` uses `nid_type = int64_t` and records the CVE |
| CVE-2024-52920 | Huge `getdata` CPU DoS | **Not affected** | Upstream fix predates Bitcoin Core 27.0 (fixed in 0.20.0) |

## Triage matrix

These advisories affect Bitcoin Core versions at or before 27.0 and need a
source-level comparison before any release note claims they are fixed.

| Advisory | Area | RCPU status | Next action |
|---|---|---|---|
| CVE-2024-52914 | Orphan handling DoS | Needs audit | Compare `TxOrphanage` limits and reconsideration work bounds |
| CVE-2024-52915 | Huge `inv` messages | Needs audit | Compare `MAX_INV_SZ` handling and `m_tx_inventory_to_send` bounds |
| CVE-2024-52916 | Low-difficulty headers | Needs audit | Compare headers-sync memory limits |
| CVE-2024-52921 | Mutated blocks | Needs audit | Compare block-download dedup / mutation handling |
| CVE-2024-52922 | Stalling peers | Needs audit | Compare tx-request / block-download timeouts |
| CVE-2024-35202 | `blocktxn` crash | Needs audit | Compare compact-block `blocktxn` validation |
| CVE-2019-25220 | Headers OOM | Needs audit | Compare headers-sync memory limits |

Newer 2025/2026 advisories (for example CVE-2025-46597, CVE-2025-46598,
CVE-2025-54604, CVE-2025-54605, CVE-2025-62859, CVE-2026-117348) are tracked
separately. They may require newer base code; do not cherry-pick blindly.

## Rules

1. One advisory per branch/PR.
2. `git cherry-pick -x` the upstream fix when it applies cleanly.
3. Do not merge upstream master.
4. Do not combine a security backport with CT/PQ consensus changes.
5. Every patch needs a regression test or a documented reason why no test is
   practical.
6. Run the scoped unit gate, relevant functional tests, and a sanitizer build.
7. Security releases must not change CT activation or `40000` behavior.

## First batch

1. Audit post-27.0 advisories first: `CVE-2025-46598` (unconfirmed-tx CPU
   DoS), `CVE-2025-54604/54605` (disk filling), and `CVE-2025-62859`
   (witness-malleation block stall). These require exact upstream commits;
   do not cherry-pick from a guessed CVE-to-commit mapping.
2. Audit dependency CVEs under `depends/packages/`.
3. Only after the first batch, evaluate `CVE-2024-52921/52922` and the compact
   block fix, which touch block-download state.

## Cadence

- Monthly: advisory/CVE triage.
- Quarterly: one backport batch plus patch release.
- Yearly: decide whether to keep the 27.0 LTS branch or rebase to a newer
  upstream base.

No code changes are implied by this document alone.
