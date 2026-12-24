# RCPU Core v2.2.18

## Temporary CT-amount unlock button removed

v2.2.18 removes the overview-page "Unlock to see confidential amounts" button
and its CT-only unblind-rescan path. With the CT migration window closed and
legacy commitments treated as frozen, this button is no longer needed. The
generic wallet unlock prompt used by normal wallet operations remains.

No consensus rule, activation height or CT sunset change.