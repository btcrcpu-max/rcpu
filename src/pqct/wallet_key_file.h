// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_WALLET_KEY_FILE_H
#define RCPU_PQCT_WALLET_KEY_FILE_H

#include <pqct/wallet_key.h>

#include <cstddef>
#include <cstdint>
#include <span.h>
#include <string>
#include <vector>

namespace pqct {

inline constexpr size_t PQCT_WALLET_KEY_FILE_SALT_SIZE{16};
inline constexpr size_t PQCT_WALLET_KEY_FILE_NONCE_SIZE{12};
inline constexpr uint32_t PQCT_WALLET_KEY_FILE_ITERATIONS{200000};

/**
 * Password-encrypted key-file body: PBKDF2-HMAC-SHA512 derives the sealing key
 * from a non-empty password and 16-byte salt, then SealPqctWalletKey protects
 * the wallet bundle with ChaCha20-Poly1305. The caller supplies a fresh nonce
 * and writes the returned bytes as a file. File I/O and secure permissions are
 * the caller's responsibility.
 */
bool EncryptPqctWalletKeyFile(const PqctWalletKey& key,
                              Span<const unsigned char> password,
                              Span<const unsigned char> salt,
                              Span<const unsigned char> nonce,
                              std::vector<unsigned char>& out,
                              std::string* error = nullptr);
bool DecryptPqctWalletKeyFile(Span<const unsigned char> data,
                              Span<const unsigned char> password,
                              PqctWalletKey& key,
                              std::string* error = nullptr);

/**
 * Write/read the password-protected body to a file. Writes use a temporary
 * sibling, fsync (where supported), and atomic replace; POSIX readers reject
 * files with group/other permission bits set.
 */
bool WritePqctWalletKeyFile(const std::string& path,
                            const PqctWalletKey& key,
                            Span<const unsigned char> password,
                            Span<const unsigned char> salt,
                            Span<const unsigned char> nonce,
                            std::string* error = nullptr);
bool ReadPqctWalletKeyFile(const std::string& path,
                           Span<const unsigned char> password,
                           PqctWalletKey& key,
                           std::string* error = nullptr);

} // namespace pqct

#endif // RCPU_PQCT_WALLET_KEY_FILE_H
