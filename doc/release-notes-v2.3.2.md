# RCPU Core v2.3.2

## Existing PQ address uses the QR payment-request view

v2.3.2 is a GUI-only change. Consensus, activation heights, wallet format and
address formats are unchanged.

### Changes

- **PQ address** now opens the same QR payment-request dialog used by **New PQ
  address** (QR code, URI, address, Copy URI, Copy address, Save Image) instead
  of the old plain message box.
- **New PQ address** behavior is unchanged: it allocates a fresh address, adds
  it to the address book and payment-request history, and opens the QR dialog.
- Clicking **PQ address** to view the existing address does not add another
  history entry.
- Added Simplified and Traditional Chinese translations for the new PQ buttons,
  tooltips and warnings, so the labels follow the application language.