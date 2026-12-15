// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_WALLET_KEY_H
#define RCPU_PQCT_WALLET_KEY_H

#include <pqct/address.h>
#include <pqct/note_key.h>

#include <cstddef>
#include <span.h>
#include <string>
#include <vector>

namespace pqct {

/**
 * Prototype wallet key bundle: ML-DSA spending key, ML-KEM note key, and the
 * derived v2 receive address. The bundle can be serialized, but the serialized
 * form is plaintext and must be encrypted before persistent storage; wallet DB
 * integration is not implemented.
 */
struct PqctWalletKey {
    std::vector<unsigned char> spend_public_key;  // ML-DSA-65
    std::vector<unsigned char> spend_secret_key;  // ML-DSA-65
    PqctNoteKey note_key;                         // ML-KEM-768
    PqctAddress address;                          // v2 receive address
};

bool GeneratePqctWalletKey(PqctWalletKey& key);
bool IsValidPqctWalletKey(const PqctWalletKey& key);

/**
 * Checked plaintext serialization: magic, version, fixed-size key/address
 * fields, and a SHA-256 checksum. The result contains secret key material and
 * must not be written to disk without encryption.
 */
bool SerializePqctWalletKey(const PqctWalletKey& key,
                            std::vector<unsigned char>& out,
                            std::string* error = nullptr);
bool DeserializePqctWalletKey(const unsigned char* data,
                              size_t len,
                              PqctWalletKey& key,
                              std::string* error = nullptr);

/**
 * AEAD-sealed wallet key record using a caller-supplied 32-byte key and a
 * caller-supplied 12-byte nonce. The nonce is stored in the record, but the
 * caller is responsible for never reusing a (key, nonce) pair. Key derivation
 * or password handling (for example from the wallet master key) is external.
 */
bool SealPqctWalletKey(const PqctWalletKey& key,
                       Span<const unsigned char> encryption_key,
                       Span<const unsigned char> nonce,
                       std::vector<unsigned char>& sealed,
                       std::string* error = nullptr);
bool OpenPqctWalletKey(Span<const unsigned char> sealed,
                       Span<const unsigned char> encryption_key,
                       PqctWalletKey& key,
                       std::string* error = nullptr);

} // namespace pqct

#endif // RCPU_PQCT_WALLET_KEY_H
