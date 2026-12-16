// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef BITCOIN_PQ_PQ_KEYFILE_H
#define BITCOIN_PQ_PQ_KEYFILE_H

#include <support/allocators/secure.h>
#include <support/cleanse.h>

#include <string>
#include <vector>

namespace pq {

struct PQKeyFile {
    std::vector<unsigned char> pubkey;
    std::vector<unsigned char> seckey;
    std::string address;
    // v1.6.5 wrote format v1, whose MAC did not authenticate the header. Such
    // files are readable with a warning and should be migrated with `rekey`.
    bool legacy_format{false};

    ~PQKeyFile()
    {
        if (!seckey.empty()) memory_cleanse(seckey.data(), seckey.size());
    }
};

/** Derive the P2WSH PQ address for an ML-DSA-65 public key. */
bool PQAddressForKey(const std::vector<unsigned char>& pubkey, std::string& address, std::string& error);

/**
 * Write an encrypted PQ key file (AES-256-CBC + HMAC-SHA256, PBKDF2-HMAC-SHA512)
 * with 600,000 iterations by default. Decryption also accepts the legacy
 * 200,000-iteration files. The MAC authenticates version, iterations, pubkey,
 * address, salt, IV and ciphertext. The secret key must never be printed to
 * stdout or passed via argv.
 */
bool WritePQKeyFile(const std::string& path, const PQKeyFile& key, const SecureString& password, std::string& error);

/** Read and authenticate an encrypted PQ key file. */
bool ReadPQKeyFile(const std::string& path, const SecureString& password, PQKeyFile& key, std::string& error);

/** Test-only writer for the legacy v1.6.5 format. Never use for new keys. */
bool WriteLegacyPQKeyFileForTest(const std::string& path, const PQKeyFile& key, const SecureString& password, std::string& error);

} // namespace pq

#endif // BITCOIN_PQ_PQ_KEYFILE_H
