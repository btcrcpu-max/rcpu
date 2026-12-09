# RCPU Core v1.6.23

## ASERT overflow guard

The ASERT high-side guard used `INT64_MAX + (ideal < 0 ? ideal : 0)`. For the
normal `ideal >= 0` case this is exactly `INT64_MAX`, so the comparison was
always false and `nTimeDiff - ideal` was not protected by that branch. With
`nTime` being uint32 the difference cannot currently overflow, but the check is
now correct:

```cpp
nTimeDiff > INT64_MAX - ideal
```

## Assumevalid / minimum chain work refresh

Mainnet `nMinimumChainWork` and `defaultAssumeValid` were frozen at height
21,000. They now point at height 32,316 (tip - 2,016 at build time):

- `nMinimumChainWork`: `000...16e29b399f1fe`
- `defaultAssumeValid`: `7875c770...cbf5e8fe`

## Fee accumulation overflow

Confidential fee accumulation now uses `CheckedAdd` before `MoneyRange`, so a
pathological set of fee outputs cannot invoke signed-overflow UB.

## Process

- Added `.github/CODEOWNERS` for consensus, kernel, PoW, validation, wallet and
  workflows.
- Added a SECURITY.md audit-status note: internal reviews are not a third-party
  full-code audit.

## Not changed

- v2 transactions with an empty-script output are already rejected by
  `IsStandardTx` (only v3 fee outputs are exempt), so there is no relay path for
  the v2 empty-script "silent fee" case. A consensus rejection would be a
  separate height-gated rule.
- CT sunset, PQ activation, ECDSA sunset and all consensus parameters are
  unchanged.
