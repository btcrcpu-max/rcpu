// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/wallet_key.h>

#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pqct/merkle.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <cstring>
#include <utility>

namespace pqct {
namespace {

static constexpr unsigned char WALLET_KEY_MAGIC[8] = {'P', 'Q', 'C', 'T', 'W', 'K', 'E', 'Y'};
static constexpr unsigned char WALLET_KEY_VERSION{1};
static constexpr size_t WALLET_KEY_ADDRESS_SIZE{
    8 + 1 + 32 + pq::MLKEM768_PUBKEY_SIZE + 32};
static constexpr size_t WALLET_KEY_SIZE{
    sizeof(WALLET_KEY_MAGIC) + 1 + pq::MLDSA65_PUBKEY_SIZE +
    PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES + pq::MLKEM768_PUBKEY_SIZE +
    pq::MLKEM768_SECRETKEY_SIZE + WALLET_KEY_ADDRESS_SIZE + 32};

void SetError(std::string* error, const char* message)
{
    if (error != nullptr) {
        *error = message;
    }
}

} // namespace

bool GeneratePqctWalletKey(PqctWalletKey& key)
{
    key = PqctWalletKey{};
    key.spend_public_key.assign(pq::MLDSA65_PUBKEY_SIZE, 0);
    key.spend_secret_key.assign(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES, 0);
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(
            key.spend_public_key.data(), key.spend_secret_key.data()) != 0) {
        return false;
    }
    if (!GeneratePqctNoteKey(key.note_key)) {
        return false;
    }
    if (!MakePqctAddress(
            Span<const unsigned char>{key.spend_public_key.data(),
                                      key.spend_public_key.size()},
            Span<const unsigned char>{key.note_key.public_key.data(),
                                      key.note_key.public_key.size()},
            key.address)) {
        return false;
    }
    return IsValidPqctWalletKey(key);
}

bool IsValidPqctWalletKey(const PqctWalletKey& key)
{
    if (key.spend_public_key.size() != pq::MLDSA65_PUBKEY_SIZE ||
        key.spend_secret_key.size() != PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES ||
        !IsValidPqctNoteKey(key.note_key) || !IsValidPqctAddress(key.address)) {
        return false;
    }
    Hash256 spend_hash;
    if (!HashPqctSpendKey(
            Span<const unsigned char>{key.spend_public_key.data(),
                                      key.spend_public_key.size()},
            spend_hash) ||
        spend_hash != key.address.spend_key_hash) {
        return false;
    }
    return key.address.note_public_key == key.note_key.public_key;
}

bool SerializePqctWalletKey(const PqctWalletKey& key,
                            std::vector<unsigned char>& out,
                            std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (!IsValidPqctWalletKey(key)) {
        SetError(error, "invalid PQ CT wallet key bundle");
        return false;
    }
    const std::vector<unsigned char> address = SerializePqctAddress(key.address);
    if (address.size() != WALLET_KEY_ADDRESS_SIZE) {
        SetError(error, "invalid PQ CT wallet address encoding");
        return false;
    }

    std::vector<unsigned char> encoded;
    encoded.reserve(WALLET_KEY_SIZE);
    encoded.insert(encoded.end(), WALLET_KEY_MAGIC,
                   WALLET_KEY_MAGIC + sizeof(WALLET_KEY_MAGIC));
    encoded.push_back(WALLET_KEY_VERSION);
    encoded.insert(encoded.end(), key.spend_public_key.begin(), key.spend_public_key.end());
    encoded.insert(encoded.end(), key.spend_secret_key.begin(), key.spend_secret_key.end());
    encoded.insert(encoded.end(), key.note_key.public_key.begin(),
                   key.note_key.public_key.end());
    encoded.insert(encoded.end(), key.note_key.secret_key.begin(),
                   key.note_key.secret_key.end());
    encoded.insert(encoded.end(), address.begin(), address.end());

    const Hash256 checksum = Sha256(encoded.data(), encoded.size());
    encoded.insert(encoded.end(), checksum.begin(), checksum.end());
    if (encoded.size() != WALLET_KEY_SIZE) {
        SetError(error, "PQ CT wallet key serialization produced the wrong size");
        return false;
    }
    out = std::move(encoded);
    return true;
}

bool DeserializePqctWalletKey(const unsigned char* data,
                              size_t len,
                              PqctWalletKey& key,
                              std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (data == nullptr || len != WALLET_KEY_SIZE) {
        SetError(error, "PQ CT wallet key serialization has the wrong size");
        return false;
    }
    if (std::memcmp(data, WALLET_KEY_MAGIC, sizeof(WALLET_KEY_MAGIC)) != 0) {
        SetError(error, "PQ CT wallet key serialization has the wrong magic");
        return false;
    }
    if (data[sizeof(WALLET_KEY_MAGIC)] != WALLET_KEY_VERSION) {
        SetError(error, "unsupported PQ CT wallet key serialization version");
        return false;
    }
    const Hash256 checksum = Sha256(data, len - 32);
    if (std::memcmp(checksum.data(), data + len - 32, checksum.size()) != 0) {
        SetError(error, "PQ CT wallet key serialization checksum mismatch");
        return false;
    }

    size_t offset = sizeof(WALLET_KEY_MAGIC) + 1;
    PqctWalletKey parsed;
    parsed.spend_public_key.assign(data + offset, data + offset + pq::MLDSA65_PUBKEY_SIZE);
    offset += pq::MLDSA65_PUBKEY_SIZE;
    parsed.spend_secret_key.assign(
        data + offset, data + offset + PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    offset += PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES;
    parsed.note_key.public_key.assign(
        data + offset, data + offset + pq::MLKEM768_PUBKEY_SIZE);
    offset += pq::MLKEM768_PUBKEY_SIZE;
    parsed.note_key.secret_key.assign(
        data + offset, data + offset + pq::MLKEM768_SECRETKEY_SIZE);
    offset += pq::MLKEM768_SECRETKEY_SIZE;
    if (!DeserializePqctAddress(data + offset, WALLET_KEY_ADDRESS_SIZE, parsed.address)) {
        SetError(error, "PQ CT wallet key serialization has an invalid address");
        return false;
    }
    offset += WALLET_KEY_ADDRESS_SIZE;
    if (offset != len - 32 || !IsValidPqctWalletKey(parsed)) {
        SetError(error, "PQ CT wallet key serialization is inconsistent");
        return false;
    }
    key = std::move(parsed);
    return true;
}

} // namespace pqct
