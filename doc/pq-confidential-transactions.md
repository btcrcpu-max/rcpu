# Post-quantum Confidential Transactions (PQ CT) on RCPU

Status: **research prototype**. The isolated cryptographic foundation, a masked
candidate zero-knowledge STARK proof, standalone proof serialization, a
standalone v4 transaction wire prototype and validator, transaction-context/
ML-DSA signature binding helpers, an ML-KEM-768 primitive wrapper, an isolated
AEAD note format, an isolated v2 address/script format, an isolated
note-key/scanning primitive, a serializable and AEAD-sealable wallet key bundle,
a password-protected key file with atomic I/O, a wallet-side spend builder, an in-memory UTXO-set prototype, and a block-body validation
prototype exist. The field-level `CTransaction` v4 layout now uses normal
`vin`/`vout`, witness-carried ML-DSA signatures, a transaction-level proof and
fee, and adapters for conversion, validation, UTXO application, and wallet
scanning. Version 4 is wired into `CheckTransaction`, `CheckTxInputs`,
activation heights, coinbase fees, UTXO insertion, mempool policy, script-skip
and P2P proof budgeting. The RCPU wallet database now stores the ML-DSA spend
key record v2 with a wallet-custodied ML-KEM note key and PQ CT v2 address,
with v1-record loading/upgrade and wallet-master-key encryption. Wallet receive
note scanning/balance, `getpqctbalance`, `listpqctunspent`, a public
`depositpqct` bootstrap path, and a `sendpqct` build/sign/broadcast path are
implemented; a regtest functional test covers deposit, v4 send/receive and
wallet backup/restore. HD derivation and compact address/key-directory work
remain pending. The internal audit is complete with explicitly accepted
residual risks (see [pqct-internal-audit.md](pqct-internal-audit.md)); it is
not an independent audit, not a formal proof, and no production privacy is
claimed.

The final consensus-facing transaction, coinbase, UTXO and activation design
is specified in [pqct-consensus-design.md](pqct-consensus-design.md).

**Mainnet scheduling note (v2.0.11):** v4 is wired into the consensus code and
remains active on testnet/regtest for history and research, but mainnet does
not schedule it: `nPQCTActivationHeight` is `INT_MAX`. The v4 STARK/FRI
soundness target is approximately 64-bit, so mainnet keeps the transparent
ML-DSA-65 activation at block 40000 and leaves PQ CT privacy to a future
128-bit v5 consensus upgrade. `getpqctaddress`, `depositpqct` and `sendpqct`
refuse on mainnet with "not scheduled"; `getpqinfo` reports the `INT_MAX`
activation height. v2.0.10 and earlier still activate v4 at 40000 and must be
upgraded before that height.

**v5 Scheme A candidate (v2.0.11+ work):** `PQCTSTK5` is implemented as two
independent `PQCTSTK4` instances with separate masks, transcripts and FRI
domains. v5 uses transaction version 5, carries the proof in the first input's
witness, preserves the address/commitment format, and adds a transparent
withdraw/exit path. The v4 transaction family remains historical after
activation. `nPQCTV5ActivationHeight` is `INT_MAX` on mainnet, `40000` on
testnet and `600` on regtest. Mainnet activation remains unscheduled. See
[pqct-v5-scheme-a-design.md](pqct-v5-scheme-a-design.md).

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
assumptions and must be recorded separately in the internal audit scope. The prover and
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
parameters (blowup, query count, degree bound) are chosen by the caller. The
STARK prototype now binds the FRI initial root to its `L` commitment; the
remaining production work is parameter selection and audit.

SHA-256 is intentionally separate from the in-circuit Poseidon2 hash. Both
assumptions, plus the collision resistance of the Merkle hash, must be covered
by the audit.

### 4.1 Draft AIR trace layout

The first AIR layout uses one row per input/output item. This avoids
block-boundary phase selectors and lets the range check and the whole
Poseidon2 permutation live in the same row. It is wider than a row-per-round
layout, but simpler to audit and to prototype.

For `K = num_inputs + num_outputs` active items, choose a power-of-two trace
length `T` with `K + 1 <= T` so that row `K` is a sentinel. Rows
`0..num_inputs-1` are inputs, rows `num_inputs..K-1` are outputs, and rows
`K..T-1` are dummy/sentinel rows.

Proposed columns:

| Group | Columns | Meaning |
|---|---:|---|
| Layout | 2 | `is_input`, `is_output` (public/derived; dummy = neither) |
| Range | 56 | `bit[0..55]` |
| Values | 2 | `amount`, `blinding` |
| Commitment | 4 | public commitment lanes |
| Balance | 1 | `prefix`, cumulative `sum(inputs) - sum(outputs)` before the row |
| Hash | 256 | `state[0..31][0..7]`, the 32 Poseidon2 states from section 3 |

The deterministic trace checker in `src/pqct/air.cpp` stores the layout and
commitment lanes as columns so it can validate the complete row. The STARK
prover does **not** commit those public values as private trace columns: it
interpolates them as public polynomials from the statement and the fixed
layout. The private proof trace contains `amount`, `blinding`, the 56 bits,
`prefix`, the boundary auxiliary column, the 256 hash-state columns, and one
quotient-randomizer column (317 columns).

The initial state is derived, not independent: for an active row,
`state[0] = [DOMAIN, amount, blinding, 1, 0, 0, 0, 0]`. For a dummy row,
`amount = 0`, all bits are zero, the commitment lanes are zero, and the hash
constraints are gated off. The hash columns of dummy rows are unconstrained.

Constraints (all local to a row except `prefix`):

1. The public layout is `0/1` by construction; the deterministic trace checker
   rejects any selector mismatch or `is_input * is_output != 0`.
2. For active rows, `amount = sum(bit_j * 2^j)` and every `bit_j` is boolean.
   The deterministic trace checker also forces dummy rows to zero; the STARK
   proof gates these constraints by the public active selector, so dummy-row
   private values are unconstrained and do not contribute to the statement.
3. For active rows, the state chain from `state[0]` to `state[31]` follows the
   Poseidon2 permutation exactly as implemented in
   `src/pqct/poseidon2.cpp`: initial linear layer, four initial full rounds,
   22 partial rounds, four terminal full rounds. Each transition has degree
   7 because of the x^7 S-box.
4. For active rows, `state[31][0..3]` equals the four public commitment lanes.
5. For rows `0..T-2`, `prefix[next] = prefix + (is_input - is_output) * amount`.
   The wrap transition at row `T-1` is excluded by the quotient denominator
   `Z_1`; it is not a balance transition. The boundary at row 0 is `prefix = 0`,
   and the boundary at row `K` is `prefix = fee`. Because the field budget in
   section 2 guarantees no wrap, this is the integer balance equation.
6. Active rows have `is_input + is_output = 1`; dummy rows have both zero.
   The verifier builds these selectors and the commitment lanes as public
   polynomials from the statement, so the prover does not choose them.

The local constraints have maximum degree 7; multiplying by the public active
selector polynomial raises the bound to 8 in the trace variables. Without
masking, the weighted constraint polynomial `C` has degree below `8*T`, and
`D = C / Z_1` has degree below `7*T + 1`. The masked prototype raises the FRI
degree bound to `16*T` and uses a `512*T` evaluation domain to cover the
zero-knowledge masks described in sections 4.2 and 4.3.

The trace builder and deterministic checker are implemented in
`src/pqct/air.{h,cpp}`. The masked STARK prototype in
`src/pqct/stark.{h,cpp}` adds explicit constraint evaluation, trace/quotient
commitments, the boundary auxiliary polynomial, FRI root binding, and
candidate zero-knowledge masking. Work still required for this layout:

- a formal zero-knowledge/FRI soundness proof; the masking construction was
  internally reviewed and the residual risk accepted on 2026-12-16;
- production parameter selection and audit;
- further performance and proof-size optimization of the wide-row layout (317
  private columns); the PQCTSTK4 serialization has reduced the proof from
  381,768 to 314,012 bytes but more reduction/aggregation is still required.

The wide-row width is a prototype choice. If proving time or proof size become
the bottleneck, the hash states can be split across rows later without
changing the statement or the commitment format.

### 4.2 Prototype STARK protocol (candidate zero-knowledge)

`src/pqct/stark.{h,cpp}` implements a prototype proof for the AIR in section
4.1. The prover applies candidate zero-knowledge masking as described below.
The masking and parameter choices were internally reviewed in
[pqct-stark-soundness-review.md](pqct-stark-soundness-review.md); the project
owner accepted the remaining formal-proof risk on 2026-12-16. The construction
must still not be treated as formally proven or independent assurance. The
project decision is to rely on internal audit rather than a paid external
audit; internal audit is not independent third-party assurance.

The prover uses:

- private trace columns: `amount`, `blinding`, 56 bits, `prefix`, the boundary
  auxiliary column, the 32x8 Poseidon2 state columns, and one independent
  quotient-randomizer column (317 columns total);
- public selector and commitment polynomials built from the transaction
  statement and the fixed layout;
- trace length `T = max(TraceLength(K), 128)` and evaluation coset `7 * H_M`
  with `M = 512*T`;
- a zero-knowledge mask for every private trace column except the derived
  boundary auxiliary column and the quotient-randomizer column:
  `f'_j(x) = f_j(x) + Z_T(x) * r_j(x)`, where `Z_T(x) = x^T - 1` and `r_j` is
  a fresh random polynomial of degree below 128. The mask vanishes on the
  trace domain and is applied before the coset tree is built;
- the boundary auxiliary column `B'(x) = (prefix'(x) - I(x)) / Q(x)`, where
  `I` interpolates the expected prefix values at rows 0 and `K`, and
  `Q(x) = (x - 1)(x - x_K)`. Because `Q` divides `Z_T`, the masked boundary
  column remains a polynomial;
- a weighted combination `C` of 318 AIR constraints and an independent random
  quotient randomizer `r_C(x)` of degree below 128. The prover forms
  `C'(x) = C(x) + Z_T(x) * r_C(x)` and `D'(x) = C'(x) / Z_1(x)`; the verifier
  checks `C'(x) * (x - x_last) = Z_T(x) * D'(x)` at the FRI query positions;
- a random linear combination `L` of the 317 trace columns and `D'`, a Merkle
  commitment to `L`, and FRI with degree bound `16*T`, domain `512*T`, and 26
  queries;
- the 26 FRI query indices are reused as the trace/quotient and consistency
  check points; there is no separate spot-query set.

The prover requires a caller-supplied 32-byte seed. The seed expands into the
mask polynomials; it must be fresh and unpredictable for every proof. Reusing
a seed reuses masks and defeats privacy.

The STARK transcript absorbs the transaction-context digest defined in
section 5 in addition to the statement. The verifier recomputes the transcript,
samples constraint weights and `L` coefficients, verifies the FRI proof, and
then reuses the FRI query indices to
open the trace and quotient Merkle paths. At those points it checks the
boundary relation, the quotient relation, and the `L` linear-combination
consistency; the `L` value at each query index is taken from the authenticated
first FRI layer instead of a separate spot opening. The FRI initial root is
bound to the `L` root in the STARK transcript.

The masking parameters are chosen so that the 317 columns are revealed at the
26 FRI query points while each masked column carries 128 random coefficients,
and the trace is padded to at least 128 rows. This is a candidate hiding
construction; a formal zero-knowledge argument is still required. The internal
audit reviewed the construction and accepted the remaining formal-proof risk
on 2026-12-16.

The current candidate constants (extension factor 512, degree factor 16, mask
degree 128, minimum trace length 128, 26 FRI queries) were reviewed in
[pqct-stark-soundness-review.md](pqct-stark-soundness-review.md) and have
compile-time parameter fences. Under the point-check heuristic, 26
queries at a degree/domain ratio of 1/32 give roughly 130 bits for the
constraint checks; this is not a formal FRI low-degree soundness argument.

The proof uses the `PQCTSTK4` serialization format, which deduplicates all
32-byte Merkle/FRI hashes into a canonical first-occurrence table. At `T = 128`
with the candidate parameters above, the serialized proof measured
**314,012 bytes** in the unit test, down from 381,768 bytes in `PQCTSTK2` and
575,320 bytes in the earlier parameter setting. That is still large for
production transaction/block use; further proof-size reduction, batching, or
aggregation is required. The proof bytes are now carried by the consensus v4
transaction format.

### 4.3 Zero-knowledge masking implementation (candidate; unaudited)

The masking described in section 4.2 is implemented:

- every private trace column except the derived boundary auxiliary column and
  the quotient-randomizer column receives an independent random polynomial
  `r_j` of degree below 128:
  `f'_j(x) = f_j(x) + Z_T(x) * r_j(x)`, where `Z_T(x) = x^T - 1`;
- the prefix accumulator is masked by `Z_T * r_prefix`, and the boundary
  auxiliary polynomial is recomputed as `B'(x) = (prefix'(x) - I(x)) / Q(x)`;
  because `Q` divides `Z_T`, this remains a polynomial and preserves the
  boundary identity;
- public selectors and commitments stay public and are not randomized;
- the constraint combination and quotient are recomputed from the masked
  trace, and an independent quotient randomizer `r_C` is added:
  `C' = C + Z_T * r_C`, `D' = C' / Z_1`;
- the prover takes a fresh 32-byte seed and expands the masks with a
  domain-separated SHA-256-based generator. The seed is not part of the proof;
- the trace is padded to at least 128 rows so that the 26 query openings are
  fewer than the trace length, and the FRI degree bound/domain are raised to
  `16*T` and `512*T` to cover the masks;
- the mask degree 128 is larger than the 26 FRI query points, and the quotient
  randomizer has the same degree.

Important limitations of the prototype:

- the masking degree, trace-length floor, quotient-randomizer degree, and FRI
  parameters have not been analyzed or audited as a formal zero-knowledge
  construction;
- reusing a seed reuses masks and destroys privacy; the seed lifecycle belongs
  to the wallet/prover security model;
- the SHA-256-based mask generator is a prototype PRG and should be replaced
  or reviewed before production use.

The masking implementation is therefore a **candidate** zero-knowledge
prototype, not an audited private proof.

## 5. Transaction and signature binding (prototype)

The PQ CT transaction version is **v4**, distinct from the legacy
`CT_VERSION == 3`. The consensus-facing field-level `CTransaction` v4 wire
format is fixed by [pqct-consensus-design.md](pqct-consensus-design.md); the
standalone `PQCTTX02` codec remains for internal/tool use. The following
properties are requirements:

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

The prototype implementation of this boundary is in
`src/pqct/tx_context.{h,cpp}`:

- `PqctTxContext` carries version 4, a 32-byte chain ID, `nLockTime`, input
  outpoints with sequences, output commitments plus v1 output-script and note
  bytes, and the explicit fee;
- `ComputePqctContextDigest` hashes that context with a domain-separated
  SHA-256 encoding, and the STARK transcript absorbs this digest;
- `ComputePqctProofHash` hashes the serialized `PQCTSTK4` proof;
- `ComputePqctSignatureHash` hashes the context digest, proof hash, and input
  index, domain-separated for PQ CT;
- `PQCT_MLDSA_CONTEXT` is `RCPU-PQCT-TX-v1`, used as the ML-DSA context
  string for the per-input signature;
- `PqctContextMatchesStatement` checks the context version, input count,
  output commitments, and fee against the proof statement.

`src/pq/pqct_signature.{h,cpp}` now implements the ML-DSA-65 sign/verify
helpers for this message:

- `SignPqctInputSignature` signs the 32-byte signature hash with the ML-DSA
  context `RCPU-PQCT-TX-v1` and returns a 3309-byte signature;
- `VerifyPqctInputSignature` recomputes the context digest, proof hash, and
  input-bound message and verifies the signature.

`src/pqct/transaction.{h,cpp}` adds a standalone v4 prototype. Its `PQCTTX02`
wire format contains:

- version 4 and `nLockTime`;
- inputs with outpoint, sequence, optional 3309-byte ML-DSA signature, and
  optional 1952-byte ML-DSA spending public key;
- outputs with commitment, v2 recipient script, and v1 note bytes;
- explicit fee and the serialized `PQCTSTK4` proof.

The transaction codec enforces the 50-input/50-output limits, signature
lengths of 0 or 3309 bytes, public-key lengths of 0 or 1952 bytes,
script/note/proof size limits, canonical commitment decoding, and exact-length
decoding. The field-level `CTransaction` v4 layout now uses normal
`vin`/`vout` with the PQCT value prefix, witness-carried ML-DSA signatures,
and transaction-level proof/fee fields. `CheckTransaction` validates the v4
shape and `CheckTxInputs` gates and validates it at
`nPQCTActivationHeight`; the family is not usable before that height. The
standalone prototype validator in `src/pqct/tx_validation.{h,cpp}` calls the
proof and ML-DSA helpers; it is described below. Output scripts have a v2
PQ CT address format; note ciphertexts have a v1 ML-KEM/AEAD format described
in section 6. The RCPU wallet DB stores the ML-DSA spend key, ML-KEM note key,
and PQ CT address; wallet receive scanning, balance, and `sendpqct` are
implemented, with functional coverage and remaining wallet UX work listed in
section 7.

In `primitives/transaction.h`, v4 serializes as a normal witness transaction:
`nVersion(4) || [witness marker/flag] || vin || vout || [witness] ||
vchPqctProof || nPqctFee || nLockTime`. Legacy and CT v1-v3 serialization is
unchanged. In v4 inputs, ML-DSA signatures/public keys are witness data;
`vchPqctProof` and `nPqctFee` are non-witness fields and therefore part of the
txid. `CheckTransaction` validates the v4 shape; `CheckTxInputs` enforces the
activation height and performs the contextual proof/signature check. Versions
above 4 are rejected.

`src/pqct/ctransaction_adapter.{h,cpp}` converts between the field-level
`CTransaction` v4 and the internal `PqctTransaction` via
`ConvertPqctTransaction`, and validates spent-output contexts through
`ValidatePqctCTransaction`.
`ValidateAndApplyPqctCTransaction` also atomically applies a transaction to the
in-memory `PqctUtxoSet`; `src/pqct/ctransaction_block.{h,cpp}` applies an
ordered set of v4 transactions atomically on a working UTXO copy.
`src/pqct/ctransaction_wallet.{h,cpp}` scans v4 outputs with a note key.
`CheckTransaction` and `CheckTxInputs` now use the conversion/validation
adapters on the consensus path; wallet integration remains a separate
prototype.

`src/pqct/address.{h,cpp}` defines the v2 receive address and output script. An
address carries a SHA-256 hash of the ML-DSA-65 spending public key and the
full ML-KEM-768 note public key. The spending public key is revealed in the
transaction input and checked against that hash. The binary address is 1257
bytes (magic, version, spend-key hash, note key, and a SHA-256 checksum); the
output script is 1221 bytes (magic, version, spend-key hash, and note key).
The address is still large because it carries the full ML-KEM-768 public key;
production will need a key directory or a shorter committed representation.
`EncodePqctAddressString`/`DecodePqctAddressString` provide a prototype text
form: `pqct1` followed by standard Base64 of the binary v2 address (1,681
characters for the current 1,257-byte address).

`src/pqct/tx_validation.{h,cpp}` adds an isolated transaction validator. It
checks:

- transaction shape and limits;
- that each input's outpoint matches the supplied spent output;
- that no input outpoint is duplicated;
- that the spent-output scripts and every transaction output script parse as
  v2 PQ CT scripts;
- that each input's ML-DSA public key hashes to the spend-key hash in its
  spent-output script;
- that the proof statement and v4 context agree on input count, output
  commitments, and fee;
- that the serialized proof parses and verifies;
- that every input carries a valid ML-DSA signature over the context digest,
  proof hash, and input index.

The validator takes a prototype `PqctSpentOutput` carrying the outpoint,
commitment, and `script_pubkey`. It parses the v2 scripts, checks that each
input-provided ML-DSA public key matches the spend-key hash in its
spent-output script, and verifies the signature with that key. It does
**not** yet resolve scripts from a UTXO set, validate note ciphertexts, or
connect to `CTransaction` consensus validation.

`src/pqct/utxo.{h,cpp}` adds an in-memory `PqctUtxoSet`. It resolves each
input's outpoint to a `PqctCoin` (commitment plus v2 script), calls the
standalone validator, and then atomically removes the spent coins and adds the
new outputs. It also detects missing coins, duplicate insertions, and repeated
application of the same transaction. Transaction IDs are prototype SHA-256
digests of the serialized `PQCTTX02` transaction; note ciphertexts are not
stored in the UTXO entry.

`src/pqct/block.{h,cpp}` defines `PqctBlock` (an ordered transaction body,
without a block header) and `ValidateAndApplyBlock`. The block validator works
on a copy of the UTXO set and commits only if every transaction applies in
order, so intra-block double spends or a bad later transaction leave state
unchanged. It has no coinbase/reward, difficulty, header chain, or
`CBlock`/consensus integration.

`src/pqct/tx_builder.{h,cpp}` adds a wallet-side spend builder. It takes owned
inputs (coin, recovered amount/blinding, ML-DSA public/secret key) and
recipient outputs (v2 address, amount, blinding, nonce), checks balance,
commitments, input-script/public-key agreement, and duplicate output nonces,
encrypts the output notes, proves the STARK, and signs each input. The caller
must supply a fresh proof seed, independent output blinds, and unique output
nonces. The builder is not connected to a persistent wallet or
`CTransaction` yet.

`src/pqct/wallet_key.{h,cpp}` adds a `PqctWalletKey` containing an ML-DSA-65
spending key pair, an ML-KEM-768 note key pair, and the derived v2 receive
address. `GeneratePqctWalletKey` and validation are implemented; validation
also self-checks the ML-DSA spend key pair with sign/verify and the ML-KEM note
key pair with encapsulate/decapsulate. A checked
plaintext serialization (`PQCTWKEY`, 10,866 bytes) is also implemented; it
contains secret key material, so persistent storage must encrypt it first.
`SealPqctWalletKey`/`OpenPqctWalletKey` provide an AEAD-sealed record
(`PQCTSEAL`, 10,903 bytes) using ChaCha20-Poly1305. The caller supplies a
32-byte encryption key and a fresh 12-byte nonce; the nonce is stored in the
record. Key derivation/passphrase handling and wallet DB integration are
external and still missing. `src/pqct/wallet_key_file.{h,cpp}` wraps that
record in a 10,933-byte password file body: PBKDF2-HMAC-SHA512 (200,000
iterations, 16-byte salt) derives the 32-byte sealing key, and
ChaCha20-Poly1305 authenticates the bundle. The caller supplies a 12-byte
nonce. `WritePqctWalletKeyFile`/`ReadPqctWalletKeyFile` add atomic
sibling-temp writing, fsync/atomic replace, POSIX 0600 creation, and a
POSIX permission check that rejects group/other-readable key files.

The ML-DSA signature is verified natively per input. Aggregating STARK proofs
does not aggregate ML-DSA verification; that cost remains linear in the number
of signed inputs unless a separate signature-aggregation design is introduced.

## 6. Note delivery (required before wallet activation)

A PQ CT output cannot be spent by its recipient until the recipient learns the
amount and blinding. The legacy CT path solved this with an ECDH-based nonce;
that construction is not post-quantum and is not reused here.

The candidate design is ML-KEM-768 to encapsulate a note key to the recipient,
followed by authenticated encryption of the note payload (amount, blinding,
and any recovery metadata). The ML-KEM-768 primitive is now vendored from
PQClean under `src/pq/mlkem768` with wrappers for key generation,
encapsulation, and decapsulation, plus size/tamper tests. The shared FIPS202
and randombytes implementations come from the existing ML-DSA-65 tree.

`src/pqct/note.{h,cpp}` implements the v1 note format:

- the encrypted payload is an 8-byte canonical amount followed by an 8-byte
  canonical blinding; the amount must be below `2^56`;
- the recipient key is an ML-KEM-768 public key; encapsulation produces a
  1088-byte ciphertext and a 32-byte shared secret;
- the AEAD key is
  `SHA256("RCPU-PQCT-NOTE-KEY-v1" || shared_secret || commitment || kem_ct)`;
- the AEAD AAD is
  `"RCPU-PQCT-NOTE-AAD-v1" || version || commitment`;
- the payload is encrypted with ChaCha20-Poly1305 using a caller-supplied
  12-byte nonce;
- the wire note is
  `version(1) || kem_ct(1088) || nonce(12) || aead_payload+tag(32)`, for 1133
  bytes total;
- decryption checks version and length, decapsulates, authenticates the AEAD,
  rejects non-canonical or out-of-range payloads, and re-derives the output
  commitment before returning the note.

The note is bound to the output commitment through both key derivation and
AAD; transaction-level binding comes from the STARK context digest, which
includes the output commitment, script, and note bytes. Tests cover round trip,
wrong ML-KEM key, wrong commitment, fresh KEM ciphertext with the same nonce,
oversized amount/nonce, and tampering of each note region.

`src/pqct/note_key.{h,cpp}` provides an ML-KEM-768 note key pair and size
validation. `src/pqct/note_scan.{h,cpp}` scans outputs with one secret key and
returns the matching output indices and decrypted amount/blinding pairs. The
key-based overload parses the v2 output script and skips outputs whose script
note key differs from the wallet key before ML-KEM decapsulation; the raw
secret-key overload remains trial-decryption. Tests cover multiple keys, wrong
keys, tampered notes, mismatched commitments, invalid notes, mismatched script
keys, and invalid secret-key sizes. `ScanPqctCTransaction` wraps the same scan
behind the CTransaction v4 adapter.

RCPU wallet DB integration is now present: `PQKeyRecord` version 2 stores the
ML-KEM note key and the derived v2 PQ CT address alongside the existing ML-DSA
spend key. Version-1 records remain loadable and are upgraded when the note
key is created. Both secrets are encrypted under the wallet master key, cleared
while the wallet is locked, and restored on unlock. `getpqctaddress` creates or
returns the wallet's PQ CT address, and `getpqinfo` reports key/address and
activation status. Version-2 records are forward-only: pre-PQCT wallet binaries
reject the new version, so back up the wallet before enabling PQ CT and do not
downgrade after the note key has been written.

Wallet receive scanning and balance are implemented through the normal wallet
transaction path (`getpqctbalance`, `listpqctunspent`, and wallet credit/history
decryption), and `sendpqct` builds, proves, signs and broadcasts v4
transactions using wallet-owned v4 UTXOs. `depositpqct` creates the public
bootstrap deposit; `sendpqct` can spend both confidential v4 outputs and those
public deposit inputs. The regtest functional test covers public deposit,
v4 send/receive, and a wallet-backup/restore round trip. Still missing: HD
derivation, address/key discovery, compact production address encoding,
scanning performance, the nonce lifecycle, RPC destination/change semantics,
and an internal security review of the note and address formats. The note encryption is bound to the output commitment, not directly to
a chain ID or transaction context. ML-KEM-768 and the note format are not
production-audited; PQ CT remains a prototype.

## 7. Activation and rollout constraints

- Keep legacy CT sunset and ECDSA sunset policy unchanged.
- Activate as a new optional transaction family at the existing PQ/CT-sunset
  heights: mainnet 40000, testnet 35000, regtest 500. This is a coordinated
  hard fork; all nodes must upgrade for those heights.
- Bootstrap is via a public deposit: a v1/v2/v3 transaction may create an
  explicit output to a v4 PQ CT script (null nonce, empty note); v4 spends it
  as a public input with commitment `Commit(amount, 0)`. `depositpqct` creates
  the deposit, and `sendpqct` consumes it. The deposit amount is public; this
  rule and its standardness exception were internally reviewed and accepted in
  the 2026-12-16 audit completion.
- Reject old `CT_VERSION == 3` outputs from the PQ CT pool and reject PQ CT
  outputs from the legacy CT pool.
- Start on regtest with deterministic vectors, then testnet, then mainnet.
  The current heights are the agreed schedule. The internal audit gate is
  complete with accepted risks; the release/upgrade plan must still be
  executed, and heights may be moved if it is not ready.
- The project's internal audit is complete with explicitly accepted residual
  risks (2026-12-16), but it is not an independent third-party audit, not a
  formal proof, and not a production-privacy claim. A paid external audit is
  not required by the project decision.

## 8. Current implementation status

The current prototype implements the isolated cryptographic foundation plus a
masked, candidate zero-knowledge STARK proof over the draft AIR:

- `src/pqct/params.h`: field, commitment, amount/fee, and count budget.
- `src/pqct/goldilocks.{h,cpp}`: portable Goldilocks arithmetic.
- `src/pqct/poseidon2.{h,cpp}`: width-8 Poseidon2 permutation with the
  Goldilocks constants, permutation KAT from Plonky3, and a 32-state trace
  helper.
- `src/pqct/commitment.{h,cpp}`: domain-separated commitment and canonical
  32-byte serialization.
- `src/pqct/statement.{h,cpp}`: PQ CT statement/witness validation for
  commitments, 56-bit amount bounds, fee bounds, and integer balance.
- `src/pqct/air.{h,cpp}`: the draft wide-row trace builder and deterministic
  trace checker for the layout in section 4.1.
- `src/pqct/ntt.{h,cpp}`: Goldilocks radix-2 NTT and polynomial convolution.
- `src/pqct/merkle.{h,cpp}`: SHA-256 Merkle commitment and inclusion proofs.
- `src/pqct/transcript.{h,cpp}`: SHA-256 Fiat-Shamir transcript with domain and
  counter separation.
- `src/pqct/fri.{h,cpp}`: fold-by-two FRI low-degree-test prototype with
  Merkle query openings and a final constant layer.
- `src/pqct/stark.{h,cpp}`: masked, candidate zero-knowledge STARK proof
  prototype over the draft AIR, including coset evaluation,
  quotient/boundary commitments, FRI-query-aligned consistency checks, and FRI
  integration.
- `src/pqct/stark_serialize.{h,cpp}`: `PQCTSTK4` proof encoding with a
  canonical deduplicated hash table and bounded, canonical decoding.
- `src/pqct/tx_context.{h,cpp}`: prototype v4 transaction context digest,
  proof hash, and per-input ML-DSA signature message binding.
- `src/pqct/transaction.{h,cpp}`: standalone v4 transaction structure and
  `PQCTTX02` codec with structural limits.
- `src/pqct/tx_validation.{h,cpp}`: isolated v4 validator covering shape,
  UTXO outpoint binding, duplicate inputs, statement/context, STARK proof, and
  ML-DSA signatures.
- `src/pqct/utxo.{h,cpp}`: in-memory UTXO set, input resolution, atomic
  validation/application, and prototype transaction IDs.
- `src/pqct/block.{h,cpp}`: ordered block-body validation with atomic UTXO
  application.
- `src/primitives/transaction.{h,cpp}`: field-level `CTransaction` v4 with
  CT-style vin/vout, witness signatures, proof/fee fields.
- `src/consensus/tx_check.cpp`: v4 structural checks and coinbase rejection.
- `src/consensus/tx_verify.cpp`: v4 activation gate, spent-output/proof
  validation, fee return and sigop/P2P accounting integration.
- `src/pqct/ctransaction_adapter.{h,cpp}`: conversion/validation bridge between
  field-level CTransaction v4, the standalone validator, and the in-memory PQ
  CT UTXO set.
- `src/pqct/ctransaction_block.{h,cpp}`: atomic transaction-set application
  over CTransaction v4 transactions.
- `src/pqct/ctransaction_wallet.{h,cpp}`: v4 note scanning for the wallet
  prototype.
- `src/pqct/tx_builder.{h,cpp}`: wallet-side transaction builder that creates
  output commitments/notes, proves the STARK, and signs inputs.
- `src/pqct/wallet_key.{h,cpp}`: ML-DSA/ML-KEM wallet key bundle, derived v2
  receive address, checked plaintext serialization, and AEAD-sealed record.
- `src/pqct/wallet_key_file.{h,cpp}`: password-protected key file using
  PBKDF2-HMAC-SHA512, the sealed wallet key record, and atomic file I/O.
- `src/wallet/wallet.{h,cpp}`, `src/wallet/walletdb.cpp`, and
  `src/wallet/rpc/pq.cpp`: wallet-custodied v2 `PQKeyRecord` with ML-KEM note
  key, v1 load/upgrade, master-key encryption, lock clearing, and
  `getpqctaddress`/`getpqinfo`.
- `src/pq/pqct_signature.{h,cpp}`: ML-DSA-65 sign/verify helpers for the
  per-input PQ CT signature message.
- `src/pq/mlkem768`: vendored PQClean ML-KEM-768 plus the RCPU keygen,
  encapsulate, and decapsulate wrapper.
- `src/pqct/note.{h,cpp}`: ML-KEM-768 + ChaCha20-Poly1305 v1 note encryption,
  decryption, commitment binding, and payload validation.
- `src/pqct/note_key.{h,cpp}` and `src/pqct/note_scan.{h,cpp}`: ML-KEM-768
  note-key generation/validation and script-prefiltered/trial-decryption
  scanning.
- `src/pqct/address.{h,cpp}`: v2 receive address and output-script format with
  ML-DSA-65 spend-key hash and full ML-KEM-768 note key, plus a Base64 text
  form.
- `src/test/pqct_tests.cpp`, `src/test/pqct_stark_tests.cpp`,
  `src/test/pqct_air_tests.cpp`, `src/test/pqct_context_tests.cpp`,
  `src/test/pqct_transaction_tests.cpp`, `src/test/pqct_tx_validation_tests.cpp`,
  `src/test/pq_mlkem_tests.cpp`, `src/test/pqct_note_tests.cpp`,
  `src/test/pqct_wallet_tests.cpp`, `src/test/pqct_address_tests.cpp`,
  `src/test/pqct_builder_tests.cpp`, `src/test/pqct_primitives_tests.cpp`, and
  `src/test/pqct_stark_proof_tests.cpp`: field, permutation KAT, commitment,
  NTT, Merkle, transcript, FRI, AIR, context binding, ML-DSA signature
  binding, transaction codec, field-level `CTransaction` v4 serialization,
  conversion/validation, v4 UTXO application, v4 wallet scanning,
  atomic v4 transaction-set application, and rejection, standalone transaction
  validation, in-memory UTXO application,
  block-body validation, wallet-side transaction building,
  wallet key generation/self-check/serialization/sealing, password-file encryption and write/read, ML-KEM round-trip/tamper, AEAD note encryption,
  script-prefiltered note scanning, address/script encoding and address text,
  and end-to-end STARK proof tests.

Not yet implemented:

- a formal zero-knowledge/FRI soundness proof; the current ~64-bit point-check
  heuristic and masking review were accepted internally as a residual risk on
  2026-12-16;
- production parameter selection, proof-size reduction/aggregation, and
  performance work; the current 314,012-byte proof and remaining DoS/economic
  review were accepted internally as a residual risk on 2026-12-16;
- functional tests across activation boundaries, reorgs, and network upgrade
  paths, plus a clean release-level `make check` baseline;
- functional send/receive network tests, wallet backup/restore, HD/address
  discovery, compact address encoding, scanning with large key sets, nonce
  lifecycle, and note/address-format security review;
- external paid audit (not required by the project decision; the internal
  audit is the acceptance gate).

Version 4 is now on RCPU's active consensus and mempool path, gated by
`nPQCTActivationHeight`, and the wallet database/scan/send/deposit path is
integrated. The current tree passes 75 PQ CT test cases, including full proof
generation/verification, wallet key-file encryption, field-level CTransaction
v4 conversion/validation, consensus `CheckTransaction`/`CheckTxInputs`
integration, and v4 UTXO insertion. The affected legacy transaction, CT,
coinbase and blind suites pass 90 test cases; `wallet_tests` passes 23 cases
including v2-record encryption, DB reload, receive note scanning, v4
transaction construction, public-deposit creation, and an end-to-end
public-deposit bootstrap spend broadcast; the regtest functional test
`wallet_pqct_spend.py` passes for deposit, v4 send/receive and backup/restore;
the ML-DSA PQ spend/activation suites pass 10 cases. A full
MSYS2/MinGW RCPU build succeeded; the full `make check`
suite has pre-existing failures also present on `origin/main` (see
`doc/pqct-build-verification.md`), and was not used as a clean gate for this
integration. This is not a claim that PQ CT is usable or that the masking
construction is an audited private proof.

The next milestone should:

1. audit the Goldilocks/Poseidon2/STARK parameters and further reduce the
   314,012-byte `PQCTSTK4` proof;
2. add functional activation/reorg coverage and run the release-level
   `make check` baseline;
3. add functional send/receive network tests, wallet backup/restore, HD
   derivation, and a compact address/key-directory representation.

## 9. References

- Poseidon2 paper: <https://eprint.iacr.org/2023/323>
- Plonky3 Goldilocks Poseidon2 parameters and KAT:
  <https://github.com/Plonky3/Plonky3/blob/main/goldilocks/src/poseidon2.rs>
- RCPU ML-DSA audit scope: `doc/pq-mldsa-audit-scope.md`
- RCPU PQ CT audit scope: [pqct-audit-scope.md](pqct-audit-scope.md)
- RCPU PQ CT internal audit: [pqct-internal-audit.md](pqct-internal-audit.md)
- RCPU PQ CT STARK/FRI internal review: [pqct-stark-soundness-review.md](pqct-stark-soundness-review.md)
- RCPU PQ CT proof-size/DoS internal review: [pqct-proof-size-dos-review.md](pqct-proof-size-dos-review.md)
- RCPU legacy CT behavior: `doc/confidential-transactions.md`
