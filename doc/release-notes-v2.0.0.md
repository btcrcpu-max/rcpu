# RCPU Core v2.0.0

## PQ CT activation (coordinated hard fork)

Version 4 post-quantum confidential transactions activate at the existing
ML-DSA / CT-sunset heights:

- mainnet: **40000**
- testnet: **35000**
- regtest: **500**

All node operators, pools and miners must upgrade before the activation height.
Old binaries cannot parse version-4 transactions and will reject blocks that
contain them. This is a coordinated hard fork, not a soft fork. Upgraded nodes
do not require a reindex because the UTXO record shape is unchanged.

Version 4 uses ML-DSA-65 for input authorization, ML-KEM-768/ChaCha20-Poly1305
notes for amount and blinding recovery, and a masked STARK proof for the
confidential value relation. Version 4 is a non-coinbase transaction family
and cannot mix with transparent or legacy CT inputs/outputs.

A public deposit bootstrap path is included: a v1-v3 transaction may create an
explicit output to a v4 PQ CT script, and a v4 transaction can spend that
deposit as a public input bound to `Commit(amount, 0)`. The first conversion
reveals its amount; later v4 outputs are confidential.

## Wallet

The wallet stores the ML-DSA spend key, ML-KEM note key and PQ CT v2 address in
the version-2 `PQKeyRecord`, with v1 loading/upgrade and wallet-master-key
encryption. New wallet RPCs:

- `getpqctaddress`
- `getpqctbalance`
- `listpqctunspent`
- `depositpqct`
- `sendpqct`

`depositpqct` creates the public bootstrap deposit; `sendpqct` selects wallet v4
UTXOs and public deposits, builds change, proves and signs a v4 transaction and
broadcasts it. Wallet receive scanning and `getpqctbalance` decrypt v4 notes.

Version-2 wallet records are forward-only: older wallet binaries reject the new
record version. Back up the wallet before enabling PQ CT and do not downgrade
after the note key has been written.

## P2P and mempool

Version-4 transactions are standard under the dedicated v4 standard weight
limit. The per-peer proof budget now admits a full protocol-maximum proof
(`MAX_PQCT_PROOF_BYTES`, 1,000,000 bytes; 32 KiB/s refill), fixing a bootstrap
issue where the previous 256 KiB burst was smaller than the 320,916-byte proof.

## Internal audit

The PQ CT internal audit is complete with explicitly accepted residual risks.
The sign-off is not an independent third-party audit, not a formal
cryptographic proof, and not a production-privacy claim. Accepted residuals
include the formal STARK/FRI soundness and zero-knowledge gap, the current
320,916-byte proof and remaining DoS/economic review, HD/compact-address work,
forward-only v2 wallet records, the pre-existing `make check` baseline, and
release/deployment readiness work.

Key documents:

- `doc/pqct-internal-audit.md`
- `doc/pqct-audit-scope.md`
- `doc/pqct-stark-soundness-review.md`
- `doc/pqct-proof-size-dos-review.md`

## Testing

The release PR passed the project CI, docker smoke and workflow-lint jobs. The
tree also passed the targeted PQ CT, legacy transaction/CT, ML-DSA, wallet and
STARK/FRI suites and the regtest wallet functional test. The full `make check`
suite still has pre-existing baseline failures that are separate from PQ CT.
