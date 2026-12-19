# RCPU Core v2.2.1

## PQ CT v5 red-team hardening

v2.2.1 is a patch release on top of v2.2.0. It does not change the v5 wire
format, address/commitment format, or activation schedule:

- Mainnet v5: planned no earlier than 60000; go/no-go review at 60000 - 2016.
- Testnet v5: 40000.
- Regtest v5: 600.

### Fixes

- Inner PQCT validation now requires a transparent output's commitment to equal
  `CommitAmount(transparent_amount, 0)`.
- PQCT v4/v5 consensus shape checks now also require `nPqctFee <= MAX_MONEY`
  in addition to the existing `PQCT_MAX_FEE` bound.
- `AcceptToMemoryPool` fast pre-check now rejects v4 transactions after v5
  activation, matching the full `CheckTxInputs` behavior.
- The mempool PQ-opcode standardness scan now skips PQCT transactions, avoiding
  false `too-many-pq-checks` rejection when proof bytes in the v5 witness item
  happen to look like `OP_CHECKPQCSIG` opcodes. This was a relay-policy
  liveness issue, not a consensus invalidity; v5 blocks remained consensus-valid.
  The rejection was proof-byte dependent, not universal (v2.2.0 CI ran the v5
  functional tests and passed, while a later seven-transfer run observed 11
  opcodes in one proof).
- Added v5 transparent-output tamper tests, dual-proof tamper/swap tests, and a
  seven-transfer block-capacity/weight-eviction test.
- Added the second-role AI red-team report and follow-up record to the
  repository.

### Review status

This remains an AI-assisted internal audit, not a human cryptography review, a
formal proof or an external audit. The formal soundness/ZK gaps recorded in
`doc/pqct-v5-soundness-analysis.md` remain open and were risk-accepted by the
project owner for the scheduled mainnet v5 activation. v5 remains an
experimental privacy feature.

There is no public-network activation change in this patch release.
