# RCPU Core v2.2.12

## CT relay floor and Etchash precheck

v2.2.12 is a policy/validation hardening release on top of v2.2.11. No consensus
rule or activation height changes.

### Fixes

- **M-3**: the `nVersion != 3` exemption from the absolute minimum relay
  feerate is removed. In RCPU version 3 is the CT version, not Bitcoin Core
  TRUC v3; CT transactions must meet the same absolute relay floor.
- **L-7**: an Etchash block's claimed result is checked against the target
  before the epoch cache is allocated/generated.
- **L-6**: `CheckPQSignature` rejects a missing/negative input amount before
  computing the PQ sighash, matching the ECDSA witness path.
- **M-4 wording**: the FRI static-assert message now states that the query
  heuristic is not a 128-bit proof; the 64-bit field caps algebraic soundness.

### Not changed

- **M-1**: a chain scan found 4,428 bit-30 (Etchash) blocks after height 29909
  and 3,271 after 31939 on mainnet, so the report's "no Etchash blocks" premise
  is false. The H-1/POW-02 rules only trigger on a >12-hour same-algorithm gap
  or a never-mined resume; the maximum observed same-algorithm gaps after
  29909 were about 5,323 seconds (Etchash) and 6,413 seconds (RandomX), so
  those branches did not activate. The current node is synced at the tip and
  no height change was made.
- **M-2**: making `GetValueOut`/`AddCoin` treat v1/v2 empty-script outputs
  differently is a consensus rule change, not a safe one-line patch. It needs
  an activation height and a migration decision.
- **L-1/L-2/L-3/L-4/L-5/L-8/L-9/L-10/L-11**: not addressed in this release.

CT wallet cutoff remains 38560; consensus sunset remains 40000.
