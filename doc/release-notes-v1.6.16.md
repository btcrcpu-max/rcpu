# RCPU Core v1.6.16

## PQ receive button state

The Qt Receive dialog now always shows the PQ address button. Before PQ
activation, while the wallet is locked, or while no PQ key can be obtained, it
is disabled and its tooltip states that PQ activates at block 40000 and requires
an unlocked wallet. A 30-second refresh enables it when activation/sync state
changes without reopening the dialog.

## PQ key generation audit fix

`GeneratePQKey()` now keeps the generated plaintext secret in memory and
encrypts a copy for wallet storage. It no longer decrypts a record immediately
after writing it, which could leave a half-initialized secret if decryption
failed. Encrypted-wallet receive and spend is covered by a new regression test.

## Verification

- wallet_pq_key.py: generation, restart, backup/restore, encrypted wallet.
- wallet_pq_spend.py: PQ receive and spend.
- wallet_pq_spend_encrypted.py: encrypted-wallet PQ receive and spend.
- CI build / build-gui / make-check / functional all pass.

This release includes v1.6.15 wallet-custodied PQ key support, v1.6.14 CT GUI
and sweep work, and all earlier PQ/CT fixes. No consensus rule or activation
height is changed.
