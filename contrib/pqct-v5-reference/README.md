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

The STARK outer transcript/public-data coupling and AIR checks are covered by
`air_reference.py`; a full independent STARK/FRI verifier is still an open H-2
item.
