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

The STARK/FRI verifier is not yet reimplemented here; that remains an open H-2
item.
