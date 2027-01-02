// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQ_MLKEM768_H
#define RCPU_PQ_MLKEM768_H

#include <span.h>

#include <cstddef>
#include <vector>

namespace pq {

inline constexpr size_t MLKEM768_PUBKEY_SIZE{1184};
inline constexpr size_t MLKEM768_SECRETKEY_SIZE{2400};
inline constexpr size_t MLKEM768_CIPHERTEXT_SIZE{1088};
inline constexpr size_t MLKEM768_SHARED_SECRET_SIZE{32};
inline constexpr size_t MLKEM768_SEED_SIZE{64};

/** Generate an ML-KEM-768 key pair. */
bool MLKEM768KeyPair(std::vector<unsigned char>& public_key,
                     std::vector<unsigned char>& secret_key);

/** Generate a deterministic ML-KEM-768 key pair from 64 seed bytes (d || z). */
bool MLKEM768KeyPairFromSeed(std::vector<unsigned char>& public_key,
                             std::vector<unsigned char>& secret_key,
                             Span<const unsigned char> seed);

/** Encapsulate to an ML-KEM-768 public key. */
bool MLKEM768Encapsulate(Span<const unsigned char> public_key,
                         std::vector<unsigned char>& ciphertext,
                         std::vector<unsigned char>& shared_secret);

/** Decapsulate an ML-KEM-768 ciphertext. */
bool MLKEM768Decapsulate(Span<const unsigned char> ciphertext,
                         Span<const unsigned char> secret_key,
                         std::vector<unsigned char>& shared_secret);

} // namespace pq

#endif // RCPU_PQ_MLKEM768_H
