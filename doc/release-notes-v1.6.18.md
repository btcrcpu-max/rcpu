# RCPU Core v1.6.18

## CT migration button refresh fix

The Overview **Migrate confidential balance** button was only evaluated at
wallet load and alert updates. A newly received confidential balance, including
a self-send that changes `ct_balance` after the page was built, could therefore
leave the button hidden.

`updateMigrateButton()` now runs on every balance change, updates visibility,
and displays the current CT amount directly in the button text, e.g.
`Migrate confidential balance (1000.00000000 RCPU)...`.

## CT balance confirmation

A confidential output is only selectable after confirmation. If a CT transfer
is still `2/未确认`, wait for one confirmation before migrating.

This release includes v1.6.17 GUI/RPC CT migration and all earlier CT/PQ fixes.
No consensus rule or activation height is changed.
