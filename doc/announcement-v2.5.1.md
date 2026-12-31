# RCPU Core v2.5.1 - wallet lock cleanup

v2.5.1 fixes `CWallet::Lock()` so extra PQ spend and note secrets are cleansed
on lock. No consensus change. The 2026-12-31 audit review is in
`doc/audit-response-2026-12-31.md`.