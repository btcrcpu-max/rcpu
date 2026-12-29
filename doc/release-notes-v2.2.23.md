# RCPU Core v2.2.23

## Encrypted wallets can unlock to create the PQ receive address

v2.2.23 fixes the Qt receive page for encrypted wallets. No consensus rule,
activation height, wallet format, or address format changes.

### Fixes

- The "PQ address" button is no longer disabled solely because the wallet is
  locked. When PQ is active and the wallet is locked, clicking it prompts for
  the passphrase, creates the wallet-custodied ML-DSA-65 key after unlock, then
  returns to the locked state.
- Added "Unlock Wallet..." to the Settings menu for encrypted wallets.
- A wallet that already has a PQ key still reads its address while locked, as
  before.
- Exact test coverage in `wallet_pq_key.py`: a locked encrypted wallet without
  a PQ key fails with the documented "unlock the wallet and retry" contract,
  succeeds after `walletpassphrase`, and produces an address independent from
  another wallet's PQ address.

### Notes

- A wallet intentionally has one wallet-custodied PQ receive key/address.
  Multiple PQ addresses per wallet would require an indexed key derivation and
  signing-path change, and are out of scope.
- The wallet password protects the PQ secret key; a locked encrypted wallet
  cannot generate a new PQ key until it is unlocked. This is expected, not an
  address-generation failure.
- Ordinary "new address" generation remains Bech32/ECDSA; use the PQ address
  button for the ML-DSA-65 receive address.