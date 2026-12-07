# RCPU Core v1.6.15

## Wallet-custodied PQ wallet (H-1)

The node wallet can now generate, store, back up, restore and spend an
ML-DSA-65 PQ key.

- Key: one ML-DSA-65 keypair per wallet, stored in the wallet database.
- Address: PQ P2WSH (`rcpu1...` on mainnet, `rrcpu1...` on regtest).
- Encryption: the PQ secret is encrypted with the wallet master key when the
  wallet is encrypted, cleared on lock and decrypted on unlock.
- Backup: `backupwallet` includes the PQ key; restore preserves the address and
  spending ability.
- Receive: `getpqaddress` / `getpqinfo`; Qt Receive dialog has a PQ address
  button when PQ is active.
- Spend: PQ P2WSH outputs are recognized as wallet-owned and signed with the
  wallet PQ key. The normal send/sendall paths accept PQ addresses.

Activation gating:

- mainnet: PQ address/spend unavailable before 40000;
- testnet: 35000;
- regtest: available for tests.

The wallet now also refuses to fall back to a P2TR change output for a P2WSH
recipient after PQ activation. This was a consensus-invalid change bug found
while testing the PQ receive path.

## Backup warning

wallet.dat now contains the only copy of the PQ secret. Back up wallet.dat
after the PQ address is created; losing it loses the PQ funds. Do not downgrade
to a pre-1.6.15 wallet after creating a PQ key.

## Included fixes

Includes v1.6.14 CT GUI/sweep work, v1.6.13 H-1 coinbase warning, v1.6.12 M-1
and M-3, v1.6.11 CT sweep/fuzz, v1.6.10 pq_keyfile/CT zero-change/GUI/genkey
and v1.6.9 C-1 mempool revalidation.

No consensus rule or activation height is changed. PQ spending still cannot
use RBF; use a competitive fee.
