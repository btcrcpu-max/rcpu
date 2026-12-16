// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQ_PQCT_SIGNATURE_H
#define RCPU_PQ_PQCT_SIGNATURE_H

#include <pqct/tx_context.h>

#include <span.h>

#include <cstdint>
#include <vector>

namespace pq {

/**
 * Sign the per-input PQ CT message with ML-DSA-65, using the PQ CT
 * domain-separation context. The signature is exactly 3309 bytes.
 */
bool SignPqctInputSignature(Span<const unsigned char> secret_key,
                            const pqct::PqctTxContext& context,
                            const pqct::Hash256& proof_hash,
                            uint32_t input_index,
                            std::vector<unsigned char>& signature);

/**
 * Verify a per-input PQ CT signature. The message is
 * SHA256("RCPU-PQCT-SIG-v1" || context_digest || proof_hash || input_index),
 * and the ML-DSA context is RCPU-PQCT-TX-v1.
 */
bool VerifyPqctInputSignature(Span<const unsigned char> public_key,
                              Span<const unsigned char> signature,
                              const pqct::PqctTxContext& context,
                              const pqct::Hash256& proof_hash,
                              uint32_t input_index);

} // namespace pq

#endif // RCPU_PQ_PQCT_SIGNATURE_H
