// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_NOTE_KEY_H
#define RCPU_PQCT_NOTE_KEY_H

#include <span.h>

#include <cstddef>
#include <vector>

namespace pqct {

/** An ML-KEM-768 key pair used to receive PQ CT notes. */
struct PqctNoteKey {
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
};

/** Generate a fresh ML-KEM-768 note key pair. */
bool GeneratePqctNoteKey(PqctNoteKey& key);

/** Generate a deterministic ML-KEM-768 note key pair from 64 seed bytes (d || z). */
bool GeneratePqctNoteKeyFromSeed(PqctNoteKey& key, Span<const unsigned char> seed);

/** Check the expected ML-KEM-768 key sizes. */
bool IsValidPqctNoteKey(const PqctNoteKey& key);

} // namespace pqct

#endif // RCPU_PQCT_NOTE_KEY_H
