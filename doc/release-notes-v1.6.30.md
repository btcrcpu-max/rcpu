# RCPU Core v1.6.30

## sweepct force actually works

v1.6.29 parsed `force` and set `coin_control.m_force_ct_sunset` after
`CreateTransaction()`, so the override was inert. The parse, sunset check and
field assignment now happen before transaction creation.

`sweepct(dest, fee_rate, dry_run, force)`:

- `force=false` (default): normal 5-day stop;
- `force=true`: allow between 38560 and 40000;
- `force=true` still fails at/after 40000.

Because confidential inputs cannot pay an explicit recipient without a
confidential change output, a forced sweep can leave a blinded change. Run
`sweepct` again with `force=true` before 40000 if that happens.

## Qt migration button

After `CTStopHeight()` the GUI asks for an explicit emergency confirmation and
passes `force=true`; before the stop height it keeps the normal one-click path.

## Regression test

`feature_ct_sweep_rpc.py` now advances regtest to 488/500 and asserts:

- normal `sweepct` fails at 489;
- `force=true` succeeds at 489;
- `force=true` fails at the 500 consensus sunset.

No consensus rule or activation height changed.
