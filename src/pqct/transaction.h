// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_TRANSACTION_H
#define RCPU_PQCT_TRANSACTION_H

#include <pqct/tx_context.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace pqct {

inline constexpr size_t PQCT_MAX_TX_SIGNATURE_BYTES = 3309; // ML-DSA-65
inline constexpr size_t PQCT_MAX_TX_PUBLIC_KEY_BYTES = 1952; // ML-DSA-65
inline constexpr size_t PQCT_MAX_TX_SCRIPT_BYTES = 10000;
inline constexpr size_t PQCT_MAX_TX_NOTE_BYTES = 10000;
inline constexpr size_t PQCT_MAX_TX_PROOF_BYTES = 8 * 1024 * 1024;
inline constexpr size_t PQCT_MAX_TX_BYTES = 16 * 1024 * 1024;

struct PqctTxInput {
    PqctOutPoint outpoint{};
    uint32_t sequence{0};
    std::vector<unsigned char> signature;
    std::vector<unsigned char> public_key; // ML-DSA-65 spending key
};

/**
 * Standalone prototype PQ CT transaction (version 4). This is not yet the
 * CTransaction wire format; it is the isolated integration target for the
 * proof, context, signatures, output scripts, and encrypted notes.
 */
struct PqctTransaction {
    uint32_t version{PQCT_TX_VERSION};
    uint32_t lock_time{0};
    std::vector<PqctTxInput> inputs;
    std::vector<PqctTxOutput> outputs;
    uint64_t fee{0};
    std::vector<unsigned char> proof;
};

/** Build the public context for this transaction and a network chain ID. */
PqctTxContext BuildPqctTxContext(const PqctTransaction& tx, const Hash256& chain_id);

/** Per-input ML-DSA message hash for this transaction and chain ID. */
Hash256 ComputePqctTransactionSignatureHash(const PqctTransaction& tx,
                                            const Hash256& chain_id,
                                            uint32_t input_index);

/** Structural limits used by the wire codec and later consensus checks. */
bool IsPqctTransactionValidShape(const PqctTransaction& tx);

/** Prototype transaction identifier: SHA-256 of the serialized transaction. */
Hash256 ComputePqctTransactionId(const PqctTransaction& tx);

/** Encode a prototype transaction in the standalone PQCTTX02 wire format. */
std::vector<unsigned char> SerializePqctTransaction(const PqctTransaction& tx);

/**
 * Decode a PQCTTX02 transaction. Returns false for truncation, trailing bytes,
 * bad magic/version, non-canonical commitments, or out-of-range sizes.
 */
bool DeserializePqctTransaction(const unsigned char* data,
                                size_t len,
                                PqctTransaction& tx);

} // namespace pqct

#endif // RCPU_PQCT_TRANSACTION_H
