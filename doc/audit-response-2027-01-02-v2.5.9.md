# Response to the v2.5.8 fourth audit

Date: 2027-01-02
Audit target: `v2.5.8` (`2b1a036`)
Fix target: `v2.5.9`

## Findings

- **N-8 (Medium) confirmed.** A backup taken after seed creation but before the
  first PQ key contained no PQ key record, so v2.5.8's
  `had_pq_seed && has_pq_keys` gate skipped expansion and rescan entirely.
- **N-9 (Low) confirmed.** The Qt async callback could observe a relocked wallet
  and defer the scan without a visible error.
- **N-10 (Low) confirmed.** While a recovery rescan was pending, a received index
  missing from the wallet history could be allocated as a new address.
- **N-11 (Info) confirmed.** The interface unlock hook needed a null-chain
  guard.
- **N-12 (Info) confirmed.** Pruned nodes retry the pending scan on every load.
- **N-1..N-7 and R-2/R-5** were rechecked and remain fixed as reported.

## Fixes

### N-8: early-backup recovery window

When a wallet has a seed record but no PQ key record, `ExpandPQSeedWindow`
derives external 0..19 and internal 1000..1019 (40 keys). Unencrypted load uses
the normal chain-attachment rescan with those keys present; an encrypted wallet
sets the persisted pending rescan on unlock. This restores the first post-backup
receive/change window while avoiding the 2000-key expansion cost. A seeded
wallet with no observed PQ usage keeps only the window on later opens; PQ usage
or a non-default allocation cursor triggers the full expansion. Backups that
already contain used PQ keys or a non-default cursor use the full expansion.

### N-10: no allocation while recovery is pending

`GenerateNextPQKey` refuses new receive/change allocation while the pending
recovery flag is set. RPC callers get a pending-rescan error instead of the
misleading unlock message, and the default `getnewaddress` path no longer falls
back to an ECDSA address while recovery is pending.

### N-9/N-11/N-12

- The locked-deferral branch now logs that the recovery scan was deferred.
- The interface unlock hook and wallet-load path guard against a missing chain.
- N-12 remains a documented retry/log behavior; pending state is retained.

## Remaining

- R-3 seed-only allocation cursor semantics.
- R-4 `LoadPQExtraSet` max-index fallback.
- R-6/F-3 per-index storage, full 2000-key import and pointer-only write
  amplification.
- N-7 Info pre-attach `created_height = 0`.
- The recovery window intentionally covers only the first 20 external and 20
  internal indexes for a backup with no PQ keys; addresses beyond that require
  `importpqseed`.
