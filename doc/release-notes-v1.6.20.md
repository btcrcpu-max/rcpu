# RCPU Core v1.6.20

## M-2 PQ check cap bypass fixed

The v1.6.19 relay-policy cap counted only canonical wallet PQ inputs
(`IsPQWitnessSpend`). A non-template P2WSH witness script such as
`<hash> OP_CHECKPQCSIG OP_DROP OP_1` still executes a full ML-DSA-65
verification, and a single script can contain multiple `OP_CHECKPQCSIG`
opcodes.

Policy now scans every witness script, counts `OP_CHECKPQCSIG` opcodes (not
inputs), and rejects more than 8 with `too-many-pq-checks`. This closes both
the non-template-script bypass and the multiple-opcodes-in-one-input variant.
It remains relay policy only; no consensus rule or activation height changes.

`pq_mldsa_tests/pq_check_opcode_count` covers canonical, non-template,
multiple-opcode and pushed-data cases. `feature_pq_input_limit.py` still
verifies that nine canonical PQ inputs are rejected.

This release includes v1.6.19 PQ PSBT and keyfile cleanup and all earlier
CT/PQ fixes.
