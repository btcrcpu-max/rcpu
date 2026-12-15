// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/wallet_key_file.h>

#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <support/cleanse.h>

#include <array>
#include <cstring>
#include <utility>

namespace pqct {
namespace {

static constexpr unsigned char WALLET_KEY_FILE_MAGIC[8] = {
    'P', 'Q', 'C', 'T', 'W', 'K', 'F', 'L'};
static constexpr unsigned char WALLET_KEY_FILE_VERSION{1};
static constexpr unsigned char WALLET_KEY_FILE_KDF_PBKDF2_SHA512{1};
static constexpr size_t WALLET_KEY_FILE_HEADER_SIZE{
    sizeof(WALLET_KEY_FILE_MAGIC) + 1 + 1 + 4 + PQCT_WALLET_KEY_FILE_SALT_SIZE};
static constexpr size_t WALLET_KEY_SEALED_SIZE{10903};
static constexpr size_t WALLET_KEY_FILE_SIZE{
    WALLET_KEY_FILE_HEADER_SIZE + WALLET_KEY_SEALED_SIZE};

void SetError(std::string* error, const char* message)
{
    if (error != nullptr) {
        *error = message;
    }
}

bool DeriveFileKey(Span<const unsigned char> password,
                   const unsigned char* salt,
                   std::array<unsigned char, 32>& key)
{
    if (password.empty()) {
        return false;
    }
    unsigned char u[CHMAC_SHA512::OUTPUT_SIZE];
    unsigned char t[CHMAC_SHA512::OUTPUT_SIZE];
    static constexpr unsigned char block_be[4] = {0x00, 0x00, 0x00, 0x01};
    {
        CHMAC_SHA512 hmac(password.data(), password.size());
        hmac.Write(salt, PQCT_WALLET_KEY_FILE_SALT_SIZE);
        hmac.Write(block_be, sizeof(block_be));
        hmac.Finalize(u);
    }
    std::memcpy(t, u, sizeof(t));
    for (uint32_t i = 1; i < PQCT_WALLET_KEY_FILE_ITERATIONS; ++i) {
        CHMAC_SHA512 hmac(password.data(), password.size());
        hmac.Write(u, sizeof(u));
        hmac.Finalize(u);
        for (size_t j = 0; j < sizeof(t); ++j) {
            t[j] ^= u[j];
        }
    }
    std::memcpy(key.data(), t, key.size());
    memory_cleanse(u, sizeof(u));
    memory_cleanse(t, sizeof(t));
    return true;
}

} // namespace

bool EncryptPqctWalletKeyFile(const PqctWalletKey& key,
                              Span<const unsigned char> password,
                              Span<const unsigned char> salt,
                              Span<const unsigned char> nonce,
                              std::vector<unsigned char>& out,
                              std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (password.empty()) {
        SetError(error, "PQ CT wallet key file password must not be empty");
        return false;
    }
    if (salt.size() != PQCT_WALLET_KEY_FILE_SALT_SIZE) {
        SetError(error, "PQ CT wallet key file salt must be 16 bytes");
        return false;
    }
    if (nonce.size() != PQCT_WALLET_KEY_FILE_NONCE_SIZE) {
        SetError(error, "PQ CT wallet key file nonce must be 12 bytes");
        return false;
    }

    std::array<unsigned char, 32> file_key{};
    if (!DeriveFileKey(password, salt.data(), file_key)) {
        SetError(error, "PQ CT wallet key derivation failed");
        return false;
    }
    std::vector<unsigned char> sealed;
    const bool sealed_ok = SealPqctWalletKey(key, file_key, nonce, sealed, error);
    memory_cleanse(file_key.data(), file_key.size());
    if (!sealed_ok) {
        return false;
    }
    if (sealed.size() != WALLET_KEY_SEALED_SIZE) {
        SetError(error, "sealed PQ CT wallet key produced the wrong size");
        return false;
    }

    std::vector<unsigned char> encoded;
    encoded.reserve(WALLET_KEY_FILE_SIZE);
    encoded.insert(encoded.end(), WALLET_KEY_FILE_MAGIC,
                   WALLET_KEY_FILE_MAGIC + sizeof(WALLET_KEY_FILE_MAGIC));
    encoded.push_back(WALLET_KEY_FILE_VERSION);
    encoded.push_back(WALLET_KEY_FILE_KDF_PBKDF2_SHA512);
    unsigned char iterations[4];
    WriteLE32(iterations, PQCT_WALLET_KEY_FILE_ITERATIONS);
    encoded.insert(encoded.end(), iterations, iterations + sizeof(iterations));
    encoded.insert(encoded.end(), salt.begin(), salt.end());
    encoded.insert(encoded.end(), sealed.begin(), sealed.end());
    if (encoded.size() != WALLET_KEY_FILE_SIZE) {
        SetError(error, "PQ CT wallet key file serialization produced the wrong size");
        return false;
    }
    out = std::move(encoded);
    return true;
}

bool DecryptPqctWalletKeyFile(Span<const unsigned char> data,
                              Span<const unsigned char> password,
                              PqctWalletKey& key,
                              std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (password.empty()) {
        SetError(error, "PQ CT wallet key file password must not be empty");
        return false;
    }
    if (data.size() != WALLET_KEY_FILE_SIZE) {
        SetError(error, "PQ CT wallet key file has the wrong size");
        return false;
    }
    if (std::memcmp(data.data(), WALLET_KEY_FILE_MAGIC,
                    sizeof(WALLET_KEY_FILE_MAGIC)) != 0) {
        SetError(error, "PQ CT wallet key file has the wrong magic");
        return false;
    }
    if (data[sizeof(WALLET_KEY_FILE_MAGIC)] != WALLET_KEY_FILE_VERSION) {
        SetError(error, "unsupported PQ CT wallet key file version");
        return false;
    }
    if (data[sizeof(WALLET_KEY_FILE_MAGIC) + 1] !=
        WALLET_KEY_FILE_KDF_PBKDF2_SHA512) {
        SetError(error, "unsupported PQ CT wallet key file KDF");
        return false;
    }
    const unsigned char* header_iterations = data.data() + sizeof(WALLET_KEY_FILE_MAGIC) + 2;
    if (ReadLE32(header_iterations) != PQCT_WALLET_KEY_FILE_ITERATIONS) {
        SetError(error, "unsupported PQ CT wallet key file iteration count");
        return false;
    }
    const unsigned char* salt = data.data() + sizeof(WALLET_KEY_FILE_MAGIC) + 6;

    std::array<unsigned char, 32> file_key{};
    if (!DeriveFileKey(password, salt, file_key)) {
        SetError(error, "PQ CT wallet key derivation failed");
        return false;
    }
    PqctWalletKey parsed;
    const bool opened = OpenPqctWalletKey(
        Span<const unsigned char>{data.data() + WALLET_KEY_FILE_HEADER_SIZE,
                                  WALLET_KEY_SEALED_SIZE},
        file_key, parsed, error);
    memory_cleanse(file_key.data(), file_key.size());
    if (!opened) {
        return false;
    }
    key = std::move(parsed);
    return true;
}

} // namespace pqct
