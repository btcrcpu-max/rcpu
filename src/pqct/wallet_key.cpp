// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/wallet_key.h>

#include <crypto/chacha20poly1305.h>
#include <crypto/common.h>
#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pqct/merkle.h>
#include <support/cleanse.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <array>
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

static constexpr unsigned char SEAL_MAGIC[8] = {'P', 'Q', 'C', 'T', 'S', 'E', 'A', 'L'};
static constexpr unsigned char SEAL_VERSION{1};
static constexpr size_t SEAL_NONCE_SIZE{12};
static constexpr size_t SEAL_HEADER_SIZE{
    sizeof(SEAL_MAGIC) + 1 + SEAL_NONCE_SIZE};
static constexpr size_t SEAL_OVERHEAD{SEAL_HEADER_SIZE + 16};
static constexpr size_t SEALED_WALLET_KEY_SIZE{WALLET_KEY_SIZE + SEAL_OVERHEAD};
static constexpr unsigned char SEAL_AAD_DOMAIN[]{"RCPU-PQCT-WALLET-SEAL-AAD-v1"};

void SetError(std::string* error, const char* message)
{
    if (error != nullptr) {
        *error = message;
    }
}

void CleansePqctWalletKeySecrets(PqctWalletKey& key)
{
    if (!key.spend_secret_key.empty()) {
        memory_cleanse(key.spend_secret_key.data(), key.spend_secret_key.size());
    }
    if (!key.note_key.secret_key.empty()) {
        memory_cleanse(key.note_key.secret_key.data(), key.note_key.secret_key.size());
    }
}

class PqctWalletKeySecretGuard
{
public:
    explicit PqctWalletKeySecretGuard(PqctWalletKey& key) : m_key(key) {}
    ~PqctWalletKeySecretGuard()
    {
        if (m_active) {
            CleansePqctWalletKeySecrets(m_key);
        }
    }
    void Release() { m_active = false; }

private:
    PqctWalletKey& m_key;
    bool m_active{true};
};

bool CheckSpendKeyPair(const PqctWalletKey& key)
{
    static constexpr unsigned char SELFCHECK_MESSAGE[] = "RCPU-PQCT-WALLET-SPEND-SELFCHECK";
    static constexpr unsigned char SELFCHECK_CONTEXT[] = "RCPU-PQCT-WALLET-SELFCHECK-v1";
    std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE, 0);
    size_t signature_size = 0;
    const bool signed_ok = PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
        signature.data(), &signature_size,
        SELFCHECK_MESSAGE, sizeof(SELFCHECK_MESSAGE) - 1,
        SELFCHECK_CONTEXT, sizeof(SELFCHECK_CONTEXT) - 1,
        key.spend_secret_key.data()) == 0 &&
        signature_size == signature.size();
    const bool verified = signed_ok && pq::VerifyMLDSA65(
        Span<const unsigned char>{key.spend_public_key.data(), key.spend_public_key.size()},
        Span<const unsigned char>{signature.data(), signature.size()},
        Span<const unsigned char>{SELFCHECK_MESSAGE, sizeof(SELFCHECK_MESSAGE) - 1},
        Span<const unsigned char>{SELFCHECK_CONTEXT, sizeof(SELFCHECK_CONTEXT) - 1});
    memory_cleanse(signature.data(), signature.size());
    return verified;
}

bool CheckNoteKeyPair(const PqctWalletKey& key)
{
    std::vector<unsigned char> ciphertext;
    std::vector<unsigned char> shared_secret;
    std::vector<unsigned char> recovered;
    if (!pq::MLKEM768Encapsulate(key.note_key.public_key, ciphertext, shared_secret) ||
        !pq::MLKEM768Decapsulate(ciphertext, key.note_key.secret_key, recovered)) {
        if (!shared_secret.empty()) memory_cleanse(shared_secret.data(), shared_secret.size());
        if (!recovered.empty()) memory_cleanse(recovered.data(), recovered.size());
        return false;
    }
    const bool matches = shared_secret == recovered;
    if (!shared_secret.empty()) memory_cleanse(shared_secret.data(), shared_secret.size());
    if (!recovered.empty()) memory_cleanse(recovered.data(), recovered.size());
    return matches;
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
    if (key.address.note_public_key != key.note_key.public_key) {
        return false;
    }
    return CheckSpendKeyPair(key) && CheckNoteKeyPair(key);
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
    PqctWalletKeySecretGuard parsed_guard(parsed);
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
    parsed_guard.Release();
    return true;
}

bool SealPqctWalletKey(const PqctWalletKey& key,
                       Span<const unsigned char> encryption_key,
                       Span<const unsigned char> nonce,
                       std::vector<unsigned char>& sealed,
                       std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (encryption_key.size() != AEADChaCha20Poly1305::KEYLEN) {
        SetError(error, "PQ CT wallet sealing key must be 32 bytes");
        return false;
    }
    if (nonce.size() != SEAL_NONCE_SIZE) {
        SetError(error, "PQ CT wallet sealing nonce must be 12 bytes");
        return false;
    }
    std::vector<unsigned char> plain;
    if (!SerializePqctWalletKey(key, plain, error)) {
        return false;
    }

    std::vector<unsigned char> aad;
    aad.insert(aad.end(), SEAL_AAD_DOMAIN, SEAL_AAD_DOMAIN + sizeof(SEAL_AAD_DOMAIN) - 1);
    aad.insert(aad.end(), SEAL_MAGIC, SEAL_MAGIC + sizeof(SEAL_MAGIC));
    aad.push_back(SEAL_VERSION);

    std::vector<unsigned char> out;
    out.reserve(SEALED_WALLET_KEY_SIZE);
    out.insert(out.end(), SEAL_MAGIC, SEAL_MAGIC + sizeof(SEAL_MAGIC));
    out.push_back(SEAL_VERSION);
    out.insert(out.end(), nonce.begin(), nonce.end());
    const size_t cipher_offset = out.size();
    out.resize(cipher_offset + plain.size() + AEADChaCha20Poly1305::EXPANSION);

    AEADChaCha20Poly1305 aead{Span<const std::byte>{
        reinterpret_cast<const std::byte*>(encryption_key.data()), encryption_key.size()}};
    aead.Encrypt(
        Span<const std::byte>{reinterpret_cast<const std::byte*>(plain.data()), plain.size()},
        Span<const std::byte>{reinterpret_cast<const std::byte*>(aad.data()), aad.size()},
        AEADChaCha20Poly1305::Nonce96{ReadLE32(nonce.data()), ReadLE64(nonce.data() + 4)},
        Span<std::byte>{reinterpret_cast<std::byte*>(out.data() + cipher_offset),
                        out.size() - cipher_offset});
    memory_cleanse(plain.data(), plain.size());
    if (out.size() != SEALED_WALLET_KEY_SIZE) {
        SetError(error, "PQ CT wallet sealing produced the wrong size");
        return false;
    }
    sealed = std::move(out);
    return true;
}

bool OpenPqctWalletKey(Span<const unsigned char> sealed,
                       Span<const unsigned char> encryption_key,
                       PqctWalletKey& key,
                       std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (encryption_key.size() != AEADChaCha20Poly1305::KEYLEN) {
        SetError(error, "PQ CT wallet sealing key must be 32 bytes");
        return false;
    }
    if (sealed.size() != SEALED_WALLET_KEY_SIZE) {
        SetError(error, "sealed PQ CT wallet key has the wrong size");
        return false;
    }
    const unsigned char* nonce = sealed.data() + sizeof(SEAL_MAGIC) + 1;
    if (std::memcmp(sealed.data(), SEAL_MAGIC, sizeof(SEAL_MAGIC)) != 0) {
        SetError(error, "sealed PQ CT wallet key has the wrong magic");
        return false;
    }
    if (sealed.data()[sizeof(SEAL_MAGIC)] != SEAL_VERSION) {
        SetError(error, "unsupported sealed PQ CT wallet key version");
        return false;
    }

    std::vector<unsigned char> aad;
    aad.insert(aad.end(), SEAL_AAD_DOMAIN, SEAL_AAD_DOMAIN + sizeof(SEAL_AAD_DOMAIN) - 1);
    aad.insert(aad.end(), SEAL_MAGIC, SEAL_MAGIC + sizeof(SEAL_MAGIC));
    aad.push_back(SEAL_VERSION);

    const size_t cipher_offset = SEAL_HEADER_SIZE;
    const size_t cipher_size = sealed.size() - cipher_offset;
    std::vector<unsigned char> plain(cipher_size - AEADChaCha20Poly1305::EXPANSION);
    AEADChaCha20Poly1305 aead{Span<const std::byte>{
        reinterpret_cast<const std::byte*>(encryption_key.data()), encryption_key.size()}};
    const bool decrypted = aead.Decrypt(
        Span<const std::byte>{reinterpret_cast<const std::byte*>(sealed.data() + cipher_offset),
                              cipher_size},
        Span<const std::byte>{reinterpret_cast<const std::byte*>(aad.data()), aad.size()},
        AEADChaCha20Poly1305::Nonce96{ReadLE32(nonce), ReadLE64(nonce + 4)},
        Span<std::byte>{reinterpret_cast<std::byte*>(plain.data()), plain.size()});
    if (!decrypted) {
        memory_cleanse(plain.data(), plain.size());
        SetError(error, "sealed PQ CT wallet key authentication failed");
        return false;
    }

    PqctWalletKey parsed;
    const bool parsed_ok = DeserializePqctWalletKey(plain.data(), plain.size(), parsed, error);
    memory_cleanse(plain.data(), plain.size());
    if (!parsed_ok) {
        return false;
    }
    key = std::move(parsed);
    return true;
}

} // namespace pqct
