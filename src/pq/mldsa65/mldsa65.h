// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQ_MLDSA65_H
#define RCPU_PQ_MLDSA65_H

#include <span.h>

#include <cstddef>
#include <vector>

namespace pq {

inline constexpr size_t MLDSA65_PUBKEY_SIZE{1952};
inline constexpr size_t MLDSA65_SIGNATURE_SIZE{3309};
inline constexpr size_t MLDSA65_CONTEXT_MAX{255};
inline constexpr size_t MLDSA65_SEED_SIZE{32};

/** Generate a deterministic ML-DSA-65 keypair from a 32-byte seed. */
bool MLDSA65KeyPairFromSeed(std::vector<unsigned char>& pubkey,
                            std::vector<unsigned char>& seckey,
                            Span<const unsigned char> seed);

/** Verify an ML-DSA-65 signature over message with a domain-separation context. */
bool VerifyMLDSA65(Span<const unsigned char> pubkey,
                   Span<const unsigned char> signature,
                   Span<const unsigned char> message,
                   Span<const unsigned char> context);

} // namespace pq

#endif // RCPU_PQ_MLDSA65_H
