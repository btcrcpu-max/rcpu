# RCPU Core v2.5.4 - PQCT v5 maintenance release

v2.5.4 is a maintenance release with no consensus or activation-height changes.
Mainnet PQ CT v5 remains at 100000; v2.5.3 and v2.5.4 are consensus-compatible.

It includes the `withdrawpqct` ECDSA-only destination guard at the ECDSA sunset,
correct `pqct_proof_format`/`getpqinfo` transition reporting, and README
activation corrections.

All nodes running v2.5.1 or earlier must still upgrade before 60000; v2.5.2
nodes must upgrade before 100000. This is internal conditional risk acceptance
for v5, not a formal proof or external audit.
