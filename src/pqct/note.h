// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_NOTE_H
#define RCPU_PQCT_NOTE_H

#include <pqct/commitment.h>
#include <pqct/goldilocks.h>

#include <span.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace pqct {

inline constexpr unsigned char PQCT_NOTE_VERSION{1};
inline constexpr size_t PQCT_NOTE_NONCE_SIZE{12};
inline constexpr size_t PQCT_NOTE_KEM_CIPHERTEXT_SIZE{1088}; // ML-KEM-768
inline constexpr size_t PQCT_NOTE_PAYLOAD_SIZE{16};          // amount + blinding
inline constexpr size_t PQCT_NOTE_AEAD_TAG_SIZE{16};
inline constexpr size_t PQCT_NOTE_CIPHERTEXT_SIZE{
    1 + PQCT_NOTE_KEM_CIPHERTEXT_SIZE + PQCT_NOTE_NONCE_SIZE +
    PQCT_NOTE_PAYLOAD_SIZE + PQCT_NOTE_AEAD_TAG_SIZE};

/** The amount and blinding payload encrypted into a PQ CT output note. */
struct PqctNote {
    Goldilocks amount;
    Goldilocks blinding;
};

/**
 * Encrypt a note to an ML-KEM-768 recipient key.
 *
 * The note is bound to the output commitment through both key derivation and
 * AEAD AAD. The caller must supply a fresh 12-byte nonce; reusing a nonce with
 * the same derived key is catastrophic for ChaCha20-Poly1305.
 */
bool EncryptPqctNote(Span<const unsigned char> recipient_public_key,
                     const Commitment& commitment,
                     const PqctNote& note,
                     Span<const unsigned char> nonce,
                     std::vector<unsigned char>& ciphertext);

/**
 * Decrypt and authenticate a PQ CT note, checking the payload against the
 * output commitment. Returns false for a wrong key, wrong commitment, wrong
 * size, wrong version, tampered ciphertext, or out-of-range amount.
 */
bool DecryptPqctNote(Span<const unsigned char> recipient_secret_key,
                     const Commitment& commitment,
                     Span<const unsigned char> ciphertext,
                     PqctNote& note);

} // namespace pqct

#endif // RCPU_PQCT_NOTE_H
