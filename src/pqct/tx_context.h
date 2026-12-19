// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_TX_CONTEXT_H
#define RCPU_PQCT_TX_CONTEXT_H

#include <pqct/commitment.h>
#include <pqct/merkle.h>
#include <pqct/statement.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace pqct {

/** The planned PQ CT transaction version. Legacy CT is version 3. */
static constexpr uint32_t PQCT_TX_VERSION = 4;
static constexpr uint32_t PQCT_V5_TX_VERSION = 5;

/** ML-DSA domain-separation context for a PQ CT signature. */
inline constexpr char PQCT_MLDSA_CONTEXT[] = "RCPU-PQCT-TX-v1";

struct PqctOutPoint {
    Hash256 txid{};
    uint32_t vout{0};
};

struct PqctInputRef {
    PqctOutPoint outpoint{};
    uint32_t sequence{0};
};

/**
 * A prototype PQ CT output. The script can hold the v2 PQ CT address script
 * from address.h; the note can hold the v1 ML-KEM/AEAD note ciphertext from
 * note.h.
 */
struct PqctTxOutput {
    Commitment commitment{};
    std::vector<unsigned char> script_pubkey;
    std::vector<unsigned char> note;
    // Set for a v5 transparent exit output. The commitment is
    // CommitAmount(amount, 0); the amount is explicit on the wire and is not
    // a secret. For v5 PQCTTX02 serialization this marker and amount are
    // encoded per output; v4 PQCTTX02 streams retain their previous layout.
    std::optional<uint64_t> transparent_amount;
};

/**
 * The public transaction context bound to both the STARK statement and the
 * ML-DSA signature. It includes the full output bytes (commitment, recipient
 * script, encrypted note) while the statement itself carries commitments.
 */
struct PqctTxContext {
    uint32_t version{PQCT_TX_VERSION};
    Hash256 chain_id{};
    uint32_t lock_time{0};
    std::vector<PqctInputRef> inputs;
    std::vector<PqctTxOutput> outputs;
    uint64_t fee{0};
};

/**
 * Canonical context digest, included in the STARK transcript and later in the
 * per-input ML-DSA signature message.
 */
Hash256 ComputePqctContextDigest(const PqctTxContext& context);

/** Domain-separated hash of a serialized STARK proof. */
Hash256 ComputePqctProofHash(const unsigned char* data, size_t len);
Hash256 ComputePqctProofHash(const std::vector<unsigned char>& proof_bytes);

/**
 * Domain-separated message for the ML-DSA signature of one PQ CT input.
 * The input index prevents cross-input signature reuse.
 */
Hash256 ComputePqctSignatureHash(const Hash256& context_digest,
                                 const Hash256& proof_hash,
                                 uint32_t input_index);

/** Check that the context's public fields match the proof statement. */
bool PqctContextMatchesStatement(const PqctTxContext& context,
                                 const PqctStatement& statement);

} // namespace pqct

#endif // RCPU_PQCT_TX_CONTEXT_H
