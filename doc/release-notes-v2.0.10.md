# RCPU Core v2.0.10

> **Superseded mainnet note (v2.0.11):** v2.0.10 scheduled PQ CT v4 at block
> 40000. v2.0.11 disables the 64-bit v4 proof system on mainnet
> (`nPQCTActivationHeight = INT_MAX`) and keeps only the transparent ML-DSA-65
> activation at 40000. v2.0.10 and earlier still activate v4 at 40000 and must
> be upgraded before that height. See `release-notes-v2.0.11.md`.

## N-12: ECDSA sunset protection on receive and send

v2.0.10 closes the remaining ECDSA-sunset wallet gap found in the v2.0.9
incremental audit.

- `getnewaddress`:
  - accepts the explicit address type `"pq"`;
  - after PQ activation, defaults to the wallet PQ P2WSH address when the
    wallet can provide a PQ key (it generates one when unlocked and none
    exists);
  - after the ECDSA sunset, refuses ECDSA address types and returns the PQ
    address by default;
  - at the ECDSA sunset, if no PQ key is available (for example, an encrypted
    wallet is still locked), it fails instead of silently issuing an ECDSA
    address.
- `CreateTransaction`:
  - after the ECDSA sunset, refuses recipients whose destination is known to
    be ECDSA-only and refuses a custom change destination that is known to be
    ECDSA-only;
  - automatic coin selection skips wallet-owned ECDSA inputs after the sunset,
    so the wallet does not construct transactions with consensus-invalid
    ECDSA inputs;
  - P2WSH and P2SH outputs are treated as ambiguous because their witness
    script cannot be determined from the output script alone.
- QR/GUI receive behavior already used `getpqaddress`; this change covers
  RPC/JSON clients as well.

## N-13: PQ address reuse and default alignment

The wallet has one PQ spend key, so PQ receive and PQ change addresses reuse
one P2WSH script. This is now documented as a privacy tradeoff; per-address PQ
key derivation is not claimed. `getrawchangeaddress` now honors
`-changetype` until the ECDSA sunset and uses the same default-PQ condition as
transaction creation.

## N-14: independent rangeproof max-value gate

`VerifyAmounts` now has separate `allow_zero_explicit` and
`enforce_max_value` parameters. Behaviour is unchanged: both rules start at
`nCTStrictRulesHeight`. The release notes for v2.0.10 again record that
historical reindex acceptance differs between pre-v2.0.8 and current nodes for
the max-value range rule; no historical violation has been established.

## N-15/N-16/N-17: audit response

- N-15: the v2.0.9 note now correctly names the failed v2.0.8 **main CI** run
  (50001500793), not a tag Release run.
- N-16: recorded as not applicable to the current code: PQ change input-size
  estimation returns 1400 vB via `IsPQScript`; it does not fall back to 68 vB
  merely because the wallet is locked. The auditor is asked to recheck.
- N-17: the Windows workflow has an explicit unsigned branch and renames
  assets with `-unsigned` when `WINDOWS_SIGNING_CERT` is absent. The step was
  renamed to make that branch explicit; no signing-state mismatch is claimed.

## Compatibility and activation

No consensus parameter or activation-height change from v2.0.9. Mainnet
40000/145120, testnet 35000/45000, and regtest 500/600 remain unchanged. No
reindex is required. `PQCTSTK4` and wallet database record layouts are
unchanged.

## Remaining open

- Full H-1: proof cost/economics and the byte-based P2P budget still require
  target-hardware measurement and a decision.
- Full H-2: formal FRI soundness/ZK analysis and external cryptography review;
  the accepted target is approximately 64-bit, not 128-bit.
- Full M-3 (dual-algorithm re-anchor credit), M-4 (presync PoW accounting),
  L-1 (raw `OP_CHECKPQCSIG` risk), and L-2 (Etchash commitment-only
  acceptance) remain for a future consensus/sync review.
- Governance M-1, per-netgroup orphan quotas N-4, orphan deletion-path tests
  N-5, and independent binary signatures N-7 remain open.
