# PQCT v5 reference helpers

Internal H-2 differential aids. These files are not an external audit and do
not constitute a formal cryptographic proof.

## `air_reference.py`

Independent Python implementation of:

- Goldilocks field arithmetic;
- the width-8 Goldilocks Poseidon2 permutation;
- `CommitAmount` for the 4-lane commitment;
- the direct `PqctAir` trace checks for the v5 fixture.

Run from the repository root:

```bash
python3 contrib/pqct-v5-reference/air_reference.py
```

Expected output:

```text
reference AIR check OK: rows=8, columns=8
reference AIR mutations rejected: blinding, amount, prefix
```

## `fri_reference.py`

Independent Python implementation of the FRI verifier used by the v5 proof:

- SHA-256 transcript and Merkle trees;
- FRI fold challenges and query derivation;
- terminal layer, final root/value and opening checks.

The C++ unit test can generate the small deterministic fixture:

```bash
RCPU_FRI_FIXTURE=fri_fixture.json \
  build-local/src/test/test_bitcoin.exe --run_test=pqct_stark_tests/fri_reference_fixture
python3 contrib/pqct-v5-reference/fri_reference.py
```

Expected output:

```text
reference FRI check OK
reference FRI mutations rejected: domain, final value, query opening
```

## `stark_reference.py`

Independent Python verifier for the complete `PQCTSTK5` proof:

- parses the `PQCTSTK5` wire format;
- rebuilds public data and the context digest;
- verifies both STARK instances with their separate domains;
- checks Merkle openings, AIR constraints, boundary/quotient relations, L
  linear combinations, FRI and the outer statement/context binding.

The C++ test can generate a full v5 fixture:

```bash
RCPU_STARK_V5_FIXTURE=stark_v5_fixture.json \
  build-local/src/test/test_bitcoin.exe --run_test=pqct_stark_proof_tests/v5_reference_fixture
python3 contrib/pqct-v5-reference/stark_reference.py
```

Expected output:

```text
reference STARK/FRI v5 check OK
reference STARK/FRI mutations rejected: context, statement
```

The formal FRI/Johnson soundness, Fiat-Shamir and ZK arguments remain open H-2
items even though independent AIR, FRI and full STARK verifiers now exist.
