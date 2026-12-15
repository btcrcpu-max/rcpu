// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_ADDRESS_H
#define RCPU_PQCT_ADDRESS_H

#include <cstddef>
#include <cstdint>
#include <vector>

namespace pqct {

inline constexpr unsigned char PQCT_ADDRESS_VERSION{1};
inline constexpr unsigned char PQCT_SCRIPT_VERSION{1};

/**
 * Prototype PQ CT receive address. It carries the full ML-DSA-65 spending
 * public key and the full ML-KEM-768 note public key. Production addresses
 * will need a more compact representation.
 */
struct PqctAddress {
    uint8_t version{PQCT_ADDRESS_VERSION};
    std::vector<unsigned char> spend_public_key; // ML-DSA-65
    std::vector<unsigned char> note_public_key;  // ML-KEM-768
};

bool IsValidPqctAddress(const PqctAddress& address);

/** Encode an address with a magic, version, both keys, and a SHA-256 checksum. */
std::vector<unsigned char> SerializePqctAddress(const PqctAddress& address);
bool DeserializePqctAddress(const unsigned char* data,
                            size_t len,
                            PqctAddress& address);

/** Encode the v4 output script that commits to both address keys. */
std::vector<unsigned char> SerializePqctScriptPubKey(const PqctAddress& address);
bool ParsePqctScriptPubKey(const unsigned char* data,
                           size_t len,
                           PqctAddress& address);

} // namespace pqct

#endif // RCPU_PQCT_ADDRESS_H
