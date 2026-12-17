// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_STARK_SERIALIZE_H
#define RCPU_PQCT_STARK_SERIALIZE_H

#include <pqct/stark.h>

#include <cstddef>
#include <vector>

namespace pqct {

/**
 * Encode a prototype PQ CT STARK proof in the standalone PQCTSTK4 wire format.
 * The format deduplicates all 32-byte Merkle hashes into a canonical
 * first-occurrence hash table, uses little-endian canonical field elements,
 * and is bounded by the deserializer's size and shape limits.
 */
std::vector<unsigned char> SerializePqctStarkProof(const PqctStarkProof& proof);

/**
 * Decode a PQCTSTK4 proof. Returns false for truncation, trailing bytes, bad
 * magic/version, non-canonical field encodings, duplicate or unused hash-table
 * entries, out-of-order references, or out-of-range sizes.
 */
bool DeserializePqctStarkProof(const unsigned char* data, size_t len, PqctStarkProof& proof);

} // namespace pqct

#endif // RCPU_PQCT_STARK_SERIALIZE_H
