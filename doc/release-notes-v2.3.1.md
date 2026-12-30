# RCPU Core v2.3.1

## PQ receive page: QR request flow and removal of ECDSA receive UI

v2.3.1 is a GUI-only wallet fix. Consensus, activation heights, wallet format
and address formats are unchanged.

### Changes

- **New PQ address** now opens the normal payment-request dialog: QR code,
  URI, address, label, amount and message, with Copy URI, Copy address and
  Save Image actions.
- The generated PQ address is added to the address book under the entered
  label and to the payment-request history, so it can be reopened later.
- The legacy **Create new receiving address** button and the ECDSA address-type
  selector were removed from the Receive page. Only **PQ address** and
  **New PQ address** remain.
- Locked encrypted wallets still get the passphrase prompt before generating
  the new PQ address.

### Tests

- CI build, build-gui and the existing functional wallet/PQ suites pass.