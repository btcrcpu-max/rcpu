// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef BITCOIN_PQ_PQ_KEYFILE_H
#define BITCOIN_PQ_PQ_KEYFILE_H

#include <string>
#include <vector>

namespace pq {

struct PQKeyFile {
    std::vector<unsigned char> pubkey;
    std::vector<unsigned char> seckey;
    std::string address;
};

/** Derive the P2WSH PQ address for an ML-DSA-65 public key. */
bool PQAddressForKey(const std::vector<unsigned char>& pubkey, std::string& address, std::string& error);

/**
 * Write an encrypted PQ key file (AES-256-CBC + HMAC-SHA256, PBKDF2-HMAC-SHA512).
 * The secret key must never be printed to stdout or passed via argv by callers.
 */
bool WritePQKeyFile(const std::string& path, const PQKeyFile& key, const std::string& password, std::string& error);

/** Read and authenticate an encrypted PQ key file. */
bool ReadPQKeyFile(const std::string& path, const std::string& password, PQKeyFile& key, std::string& error);

} // namespace pq

#endif // BITCOIN_PQ_PQ_KEYFILE_H
