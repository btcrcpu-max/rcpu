# RCPU Core v2.5.1

Wallet-only follow-up to the 2026-12-31 audit.

## Fix

- **M-1**: `CWallet::Lock()` now cleanses and clears the extra PQ spend and
  note secrets (`m_pq_extra_seckeys`, `m_pq_extra_note_seckeys`), not only the
  legacy index-0 vectors.
- Added a wallet regression test that unlocks an encrypted wallet, creates an
  index-1 PQ key, locks the wallet, and verifies both extra secrets are gone.

No consensus, activation, transaction-format or address-format change. Mainnet
PQ CT v5 remains scheduled at 60000; the H-2 formal gap is unchanged and is
still an explicit go/no-go item. See `doc/audit-response-2026-12-31.md` for the
review of the other audit findings.