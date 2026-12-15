// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_ADDRESS_H
#define RCPU_PQCT_ADDRESS_H

#include <pqct/merkle.h>

#include <span.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace pqct {

inline constexpr unsigned char PQCT_ADDRESS_VERSION{2};
inline constexpr unsigned char PQCT_SCRIPT_VERSION{2};

/**
 * Prototype PQ CT receive address. It commits to the ML-DSA-65 spending key by
 * hash and carries the full ML-KEM-768 note key. The spending public key is
 * revealed in the transaction input and checked against spend_key_hash.
 */
struct PqctAddress {
    uint8_t version{PQCT_ADDRESS_VERSION};
    Hash256 spend_key_hash{};
    std::vector<unsigned char> note_public_key; // ML-KEM-768
};

bool HashPqctSpendKey(Span<const unsigned char> spend_public_key, Hash256& hash);
bool MakePqctAddress(Span<const unsigned char> spend_public_key,
                     Span<const unsigned char> note_public_key,
                     PqctAddress& address);

bool IsValidPqctAddress(const PqctAddress& address);

/** Encode an address with magic, version, spend-key hash, note key, and checksum. */
std::vector<unsigned char> SerializePqctAddress(const PqctAddress& address);
bool DeserializePqctAddress(const unsigned char* data,
                            size_t len,
                            PqctAddress& address);

/**
 * Prototype text form: "pqct1" followed by standard Base64 of the binary v2
 * address. The binary address already carries a SHA-256 checksum. The encoded
 * string is large because the address carries the full ML-KEM-768 note key.
 */
std::string EncodePqctAddressString(const PqctAddress& address);
bool DecodePqctAddressString(std::string_view text, PqctAddress& address);

/** Encode the v4 output script that commits to the spend-key hash and note key. */
std::vector<unsigned char> SerializePqctScriptPubKey(const PqctAddress& address);
bool ParsePqctScriptPubKey(const unsigned char* data,
                           size_t len,
                           PqctAddress& address);

} // namespace pqct

#endif // RCPU_PQCT_ADDRESS_H
