# RCPU Core v2.2.8

## PQCT v5 FRI transcript binding

v2.2.8 is a v5 proof-system hardening release. It does not change CT sunset
heights, activation heights, or the v5 transaction wire format.

### Change

- For v5, the FRI transcript now absorbs a digest squeezed from the outer STARK
  transcript after the l_root commitment. FRI query positions are therefore
  bound to the statement, transaction context, constraint weights and the
  trace/quotient/l commitments.
- v4 remains on its existing transcript and FRI behavior. The v5 change applies
  to both v5 proof instances.
- A FRI unit test checks that a proof generated with a statement digest is
  rejected without it or with a different digest.

### Warning

FRI mask/l_root grinding is not claimed to be fully solved by this change.
Formal review of the FRI binding and mask freedom remains open. This release is
an internal-audit hardening step, not an external audit.

### CT migration

No change:

- Wallet CT cutoff: 38560
- Consensus CT sunset: 40000

Testnet v5 is scheduled at 40000; testnet nodes must upgrade to this release
before that height.
