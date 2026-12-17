# RCPU Core v2.0.9

## Test-only release

v2.0.9 is a test/release follow-up to v2.0.8. Runtime behavior is unchanged.

## CI correction

`getblockchaininfo` reports the new `pqct_proof_format: "PQCTSTK4"` field in
v2.0.8. The functional test `rpc_blockchain.py` compared the full key list and
was not updated for that field. This caused the v2.0.8 **main CI** run
(50001500793) to fail in the `Functional tests - RCPU CT wallet suite` step;
the v2.0.8 tag's Release builds themselves succeeded and did not run that
suite. The test now includes `pqct_proof_format`; the test passes locally.

The v2.0.8 release remains usable and contains the same runtime code. v2.0.9
exists so the published release and tag have green CI and no test expectation
drift.

## Compatibility and activation

No runtime, consensus, wallet-database, or proof-format changes from v2.0.8.
Mainnet 40000, testnet 35000, and regtest 500 activation heights are unchanged.
