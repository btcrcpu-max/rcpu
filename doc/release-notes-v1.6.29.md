# RCPU Core v1.6.29

## GUI CT warning fixed

The Qt popup now uses `CTStopHeight()` and `CT_SUNSET_WARN_MARGIN` instead of
the old `height > 39000` / "39988" constants. It triggers throughout the
30-day window (including 38560-39000, where the wallet already refuses
migration) and prints the real stop height (38560 on mainnet).

## sweepct force escape hatch

`sweepct(dest, fee_rate, dry_run, force)` adds an explicit `force` parameter.
Default `false` keeps the 5-day buffer. `force=true` allows a migration after
38560 but before the consensus sunset 40000, and writes a warning to the
wallet log. `force` cannot override the 40000 consensus freeze.

## Verifier dead code fixed

`contrib/verify_params_doc.py` no longer resets `failed` after the CT check.
It regex-matches `CT_SUNSET_MARGIN{1440}` and checks that
`doc/consensus-params.md` records the 38560 stop height.

## Cleanup

`CTStopHeight()` documentation now says it is the first blocked height; the
regtest error message reports the actual 12-block margin instead of 1440.
No consensus rule or activation height changed.
