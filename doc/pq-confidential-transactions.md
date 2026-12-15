# Post-quantum Confidential Transactions (PQ CT) on RCPU

Status: **research prototype**. This document is the working design for the
replacement confidential-transaction path. No consensus activation height,
transaction serialization, wallet support, or STARK verification is enabled by
this first milestone.

## 1. Why this exists

RCPU's original confidential transactions are based on secp256k1 Pedersen
commitments and Back-Maxwell range proofs. They are not post-quantum: the
commitments and range proofs depend on discrete-log hardness. For that reason
the existing `rcpux1...` pool is frozen at block 40000.

PQ CT is a separate transaction family. It must not reuse the old
`CT_VERSION == 3` wire format and must not attempt to revive frozen CT outputs.
The replacement is designed around the existing hybrid direction:

- **Authorization**: native ML-DSA-65 verification, reusing RCPU's existing
  `OP_CHECKPQCSIG` path. ML-DSA verification is not encoded inside the STARK.
- **Amount privacy**: a STARK over a single 64-bit prime field proves that
  hash-based amount commitments open correctly, are in range, and balance.
- **Note delivery**: the recipient must learn `(amount, blinding)` for each
  output. This requires a post-quantum encryption mechanism (for example
  ML-KEM plus authenticated encryption) or an equivalent out-of-band note
  channel. The original CT ECDH nonce scheme is not post-quantum and will not
  be reused.

## 2. Fixed parameter budget

The first version deliberately fixes a conservative budget so that the balance
equation can be checked without limb carry machinery.

| Parameter | Value | Note |
|---|---:|---|
| Base field | Goldilocks, `p = 2^64 - 2^32 + 1` | One field for the whole AIR |
| Number of inputs | at most **50** | Consensus/policy limit to be enforced by the verifier |
| Number of outputs | at most **50** | Includes change, excludes the explicit fee output |
| Amount upper bound | **exclusive** `2^56` | Every input amount and every output amount is `< 2^56` |
| Fee upper bound | exclusive `2^56` | Public input; also part of the balance statement |
| Commitment | 4 Goldilocks words = 32 bytes | Derived from a 256-bit Poseidon2 output |
| Blinding | one Goldilocks element | Must be unpredictable, unique per output, and recoverable by its owner |
| Commitment hash | Poseidon2 over Goldilocks, width 8, rate 4, capacity 4 | One-block domain-separated compression |
| Domain tag | `1` (`PQCT_COMMIT_V1`) | Distinct from any future note/proof domain |

With these values:

- `50 * 2^56 < p` for the input side;
- `51 * 2^56 < p` for the output-plus-fee side.

Therefore, once every amount and the fee are range-checked, the field equation
`sum(inputs) = sum(outputs) + fee` is equivalent to the integer equation. No
separate "non-negative" or "no overflow" inequality is needed, and no 64-bit
limb carry constraints are required for the first version.

If a later version wants 64-bit amounts or more than 50 inputs, it must add
explicit limb/carry constraints or a larger field. It must not silently raise
the bound and rely on modular equality.

## 3. Commitment construction

The amount commitment is a fixed one-block Poseidon2 compression:

```
rate = [ DOMAIN, amount_element, blinding, 1 ]
capacity = [ 0, 0, 0, 0 ]
state = rate || capacity
C = permute_Poseidon2(state)[0..4]
```

The fourth rate word is a fixed padding element. The domain tag is part of the
hashed input, not an implicit convention. The output is the first four lanes
(256 bits). Four lanes are used so that the classical collision target is
128 bits; a two-lane output would only give a 64-bit classical collision target
even though the field is 64 bits wide.

Serialization is 32 bytes: four little-endian 64-bit words. A decoder MUST
reject any lane that is not the canonical representative in `[0, p)`. Two
different 32-byte encodings must not map to the same commitment.

The commitment is binding and hiding under the following assumptions:

- the Poseidon2 instance is collision-resistant;
- the blinding is sampled uniformly from the field and kept secret;
- the domain tag and padding are never omitted or reused for another purpose.

Reusing a blinding is invalid. Equal `(amount, blinding)` pairs produce equal
commitments (linkability); a leaked blinding lets an attacker test small amount
candidates offline. Losing a blinding makes the output unspendable.

## 4. STARK statement (next milestone)

The proof is a transparent STARK over the single Goldilocks field. The public
inputs are:

- the transaction version and chain/domain identifier;
- every input outpoint and its referenced input commitment;
- every output commitment;
- the explicit fee amount.

The private witness contains, for every input and output:

- the amount in `[0, 2^56)`;
- the blinding;
- the bit decomposition used by the range check.

The AIR must enforce, for every input and output:

1. `Commit(amount, blinding)` equals the public commitment word-for-word;
2. every amount is a 56-bit non-negative integer;
3. the amount and fee bounds hold;
4. `sum(input amounts) = sum(output amounts) + fee` over the field, which is
   the integer equation because of the budget in section 2.

The verifier must additionally enforce the transaction-level limits (input and
output counts, fee bound, no duplicate inputs, and the ML-DSA authorization
rules) outside the proof. A proof must not be accepted with an unbounded number
of inputs merely because the AIR could be built for that size.

The STARK's hash/Merkle layer and the in-circuit commitment hash are separate
assumptions and must be recorded separately in the audit scope. The prover and
verifier must use fixed test vectors and domain separation for every proof
type.

The current engine primitives are:

- radix-2 NTT over Goldilocks, using multiplicative generator 7;
- SHA-256 for the protocol Merkle tree and the Fiat-Shamir transcript;
- Poseidon2 for the in-circuit amount commitment;
- a length-prefixed transcript with explicit protocol/domain tags and a
  deterministic squeeze counter;
- a fold-by-two FRI low-degree-test prototype over the Goldilocks subgroup
  domain, with Merkle openings for both points of each folding pair.

The FRI prototype is not yet parameterized for production soundness. Its
parameters (blowup, query count, degree bound) are chosen by the caller, and
the proof's initial root must be externally bound by the STARK layer.

SHA-256 is intentionally separate from the in-circuit Poseidon2 hash. Both
assumptions, plus the collision resistance of the Merkle hash, must be covered
by the audit.

## 5. Transaction and signature binding (planned)

The planned PQ CT transaction version is **v4**, distinct from the legacy
`CT_VERSION == 3`. The exact wire format is intentionally not frozen in this
milestone, but the following properties are requirements:

- Inputs are referenced by outpoint. The proof is bound to the actual UTXO
  commitment retrieved for that outpoint, not merely to an arbitrary hash.
- The ML-DSA signature message covers the transaction version, chain ID, every
  input outpoint, every output commitment, the fee, and a digest of the PQ CT
  proof/public inputs. A proof must not be replaceable while the signature
  stays valid.
- The proof's Fiat-Shamir transcript includes the same transaction context and
  chain ID. Cross-chain replay and cross-type replay must fail.
- The signature scheme is ML-DSA-65; the legacy ECDSA path and the legacy CT
  path are not used for PQ CT.
- The public fee remains visible. Privacy is amount privacy, not sender/receiver
  graph privacy.
- Coinbase outputs remain explicit and are not PQ CT outputs.

The ML-DSA signature is verified natively per input. Aggregating STARK proofs
does not aggregate ML-DSA verification; that cost remains linear in the number
of signed inputs unless a separate signature-aggregation design is introduced.

## 6. Note delivery (required before wallet activation)

A PQ CT output cannot be spent by its recipient until the recipient learns the
amount and blinding. The legacy CT path solved this with an ECDH-based nonce;
that construction is not post-quantum and is not reused here.

The candidate design is ML-KEM (preferably ML-KEM-768) to encapsulate a note
key to the recipient, followed by authenticated encryption of the note payload
(amount, blinding, and any recovery metadata). ML-KEM is not currently
integrated into RCPU; it is a prerequisite for a user-facing PQ CT wallet.
Until that is implemented and reviewed, PQ CT remains a testnet/prototype
feature, or notes must be delivered through an explicitly out-of-band channel
that is documented as such.

## 7. Activation and rollout constraints

- Keep legacy CT sunset and ECDSA sunset policy unchanged.
- Do not activate PQ CT at the same height as an unaudited consensus change.
- Activate as a new optional transaction family with an explicit height gate.
- Reject old `CT_VERSION == 3` outputs from the PQ CT pool and reject PQ CT
  outputs from the legacy CT pool.
- Start on regtest with deterministic vectors, then testnet; mainnet height is
  set only after review.
- Do not claim "post-quantum privacy" for the wallet until both the STARK and
  the note-delivery encryption are post-quantum.

## 8. Current implementation status

The current prototype implements only the isolated cryptographic foundation:

- `src/pqct/params.h`: field, commitment, amount/fee, and count budget.
- `src/pqct/goldilocks.{h,cpp}`: portable Goldilocks arithmetic.
- `src/pqct/poseidon2.{h,cpp}`: width-8 Poseidon2 permutation with the
  Goldilocks constants and permutation KAT from Plonky3.
- `src/pqct/commitment.{h,cpp}`: domain-separated commitment and canonical
  32-byte serialization.
- `src/pqct/ntt.{h,cpp}`: Goldilocks radix-2 NTT and polynomial convolution.
- `src/pqct/merkle.{h,cpp}`: SHA-256 Merkle commitment and inclusion proofs.
- `src/pqct/transcript.{h,cpp}`: SHA-256 Fiat-Shamir transcript with domain and
  counter separation.
- `src/pqct/fri.{h,cpp}`: fold-by-two FRI low-degree-test prototype with
  Merkle query openings and a final constant layer.
- `src/test/pqct_tests.cpp` and `src/test/pqct_stark_tests.cpp`: field,
  permutation KAT, commitment, NTT, Merkle, transcript, and FRI tests.

Not yet implemented:

- STARK AIR and proof serialization;
- binding the FRI initial root to the STARK trace and quotient commitments;
- the AIR trace layout and constraint polynomials for commitment opening,
  range, and balance;
- v4 transaction serialization and validation;
- ML-DSA sighash/proof binding and chain ID;
- ML-KEM note encryption and wallet scanning;
- consensus activation and mempool policy;
- independent audit.

The implementation is deliberately not wired into transaction validation,
policy, wallet, or consensus. Compiling and passing the unit tests is the exit
condition for this milestone; it is not a claim that PQ CT is usable.

## 9. References

- Poseidon2 paper: <https://eprint.iacr.org/2023/323>
- Plonky3 Goldilocks Poseidon2 parameters and KAT:
  <https://github.com/Plonky3/Plonky3/blob/main/goldilocks/src/poseidon2.rs>
- RCPU ML-DSA audit scope: `doc/pq-mldsa-audit-scope.md`
- RCPU legacy CT behavior: `doc/confidential-transactions.md`
