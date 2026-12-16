// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/address.h>

#include <crypto/sha256.h>
#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pqct/merkle.h>
#include <util/strencodings.h>

#include <cstring>
#include <utility>
#include <vector>

namespace pqct {
namespace {

static constexpr unsigned char ADDRESS_MAGIC[8] = {'P', 'Q', 'C', 'T', 'A', 'D', 'D', 'R'};
static constexpr unsigned char SCRIPT_MAGIC[4] = {'P', 'Q', 'C', 'T'};
static constexpr char ADDRESS_TEXT_PREFIX[] = "pqct1";
static constexpr unsigned char SPEND_DOMAIN[] = "RCPU-PQCT-SPEND-v1";
static constexpr size_t SPEND_KEY_HASH_SIZE{32};
static constexpr size_t ADDRESS_CHECKSUM_SIZE{32};
static constexpr size_t ADDRESS_SIZE{
    sizeof(ADDRESS_MAGIC) + 1 + SPEND_KEY_HASH_SIZE +
    pq::MLKEM768_PUBKEY_SIZE + ADDRESS_CHECKSUM_SIZE};
static constexpr size_t SCRIPT_PUBKEY_SIZE{
    sizeof(SCRIPT_MAGIC) + 1 + SPEND_KEY_HASH_SIZE + pq::MLKEM768_PUBKEY_SIZE};

} // namespace

bool HashPqctSpendKey(Span<const unsigned char> spend_public_key, Hash256& hash)
{
    if (spend_public_key.size() != pq::MLDSA65_PUBKEY_SIZE) {
        return false;
    }
    CSHA256 hasher;
    hasher.Write(SPEND_DOMAIN, sizeof(SPEND_DOMAIN) - 1);
    hasher.Write(spend_public_key.data(), spend_public_key.size());
    hasher.Finalize(hash.data());
    return true;
}

bool MakePqctAddress(Span<const unsigned char> spend_public_key,
                     Span<const unsigned char> note_public_key,
                     PqctAddress& address)
{
    if (note_public_key.size() != pq::MLKEM768_PUBKEY_SIZE) {
        return false;
    }
    Hash256 spend_hash;
    if (!HashPqctSpendKey(spend_public_key, spend_hash)) {
        return false;
    }
    PqctAddress result;
    result.version = PQCT_ADDRESS_VERSION;
    result.spend_key_hash = spend_hash;
    result.note_public_key.assign(note_public_key.begin(), note_public_key.end());
    address = std::move(result);
    return true;
}

bool IsValidPqctAddress(const PqctAddress& address)
{
    return address.version == PQCT_ADDRESS_VERSION &&
           address.note_public_key.size() == pq::MLKEM768_PUBKEY_SIZE;
}

std::vector<unsigned char> SerializePqctAddress(const PqctAddress& address)
{
    if (!IsValidPqctAddress(address)) {
        return {};
    }
    std::vector<unsigned char> encoded;
    encoded.reserve(ADDRESS_SIZE);
    encoded.insert(encoded.end(), ADDRESS_MAGIC, ADDRESS_MAGIC + sizeof(ADDRESS_MAGIC));
    encoded.push_back(address.version);
    encoded.insert(encoded.end(), address.spend_key_hash.begin(), address.spend_key_hash.end());
    encoded.insert(encoded.end(), address.note_public_key.begin(),
                   address.note_public_key.end());

    const Hash256 checksum = Sha256(encoded.data(), encoded.size());
    encoded.insert(encoded.end(), checksum.begin(), checksum.end());
    return encoded;
}

bool DeserializePqctAddress(const unsigned char* data,
                            size_t len,
                            PqctAddress& address)
{
    if (data == nullptr || len != ADDRESS_SIZE ||
        std::memcmp(data, ADDRESS_MAGIC, sizeof(ADDRESS_MAGIC)) != 0) {
        return false;
    }
    if (data[sizeof(ADDRESS_MAGIC)] != PQCT_ADDRESS_VERSION) {
        return false;
    }

    PqctAddress parsed;
    parsed.version = data[sizeof(ADDRESS_MAGIC)];
    const size_t keys_offset = sizeof(ADDRESS_MAGIC) + 1;
    std::memcpy(parsed.spend_key_hash.data(), data + keys_offset, parsed.spend_key_hash.size());
    parsed.note_public_key.assign(
        data + keys_offset + parsed.spend_key_hash.size(),
        data + keys_offset + parsed.spend_key_hash.size() + pq::MLKEM768_PUBKEY_SIZE);

    const Hash256 checksum = Sha256(data, len - ADDRESS_CHECKSUM_SIZE);
    if (std::memcmp(checksum.data(), data + len - ADDRESS_CHECKSUM_SIZE,
                    ADDRESS_CHECKSUM_SIZE) != 0) {
        return false;
    }
    address = std::move(parsed);
    return true;
}

std::string EncodePqctAddressString(const PqctAddress& address)
{
    const std::vector<unsigned char> encoded = SerializePqctAddress(address);
    if (encoded.empty()) {
        return {};
    }
    return std::string(ADDRESS_TEXT_PREFIX) +
           EncodeBase64(Span<const unsigned char>{encoded.data(), encoded.size()});
}

bool DecodePqctAddressString(std::string_view text, PqctAddress& address)
{
    static constexpr std::string_view prefix{ADDRESS_TEXT_PREFIX};
    if (text.size() <= prefix.size() || text.substr(0, prefix.size()) != prefix) {
        return false;
    }
    const auto decoded = DecodeBase64(text.substr(prefix.size()));
    if (!decoded.has_value()) {
        return false;
    }
    return DeserializePqctAddress(decoded->data(), decoded->size(), address);
}

std::vector<unsigned char> SerializePqctScriptPubKey(const PqctAddress& address)
{
    if (!IsValidPqctAddress(address)) {
        return {};
    }
    std::vector<unsigned char> script;
    script.reserve(SCRIPT_PUBKEY_SIZE);
    script.insert(script.end(), SCRIPT_MAGIC, SCRIPT_MAGIC + sizeof(SCRIPT_MAGIC));
    script.push_back(PQCT_SCRIPT_VERSION);
    script.insert(script.end(), address.spend_key_hash.begin(), address.spend_key_hash.end());
    script.insert(script.end(), address.note_public_key.begin(),
                  address.note_public_key.end());
    return script;
}

bool ParsePqctScriptPubKey(const unsigned char* data,
                           size_t len,
                           PqctAddress& address)
{
    if (data == nullptr || len != SCRIPT_PUBKEY_SIZE ||
        std::memcmp(data, SCRIPT_MAGIC, sizeof(SCRIPT_MAGIC)) != 0) {
        return false;
    }
    if (data[sizeof(SCRIPT_MAGIC)] != PQCT_SCRIPT_VERSION) {
        return false;
    }

    PqctAddress parsed;
    parsed.version = PQCT_ADDRESS_VERSION;
    const size_t keys_offset = sizeof(SCRIPT_MAGIC) + 1;
    std::memcpy(parsed.spend_key_hash.data(), data + keys_offset, parsed.spend_key_hash.size());
    parsed.note_public_key.assign(
        data + keys_offset + parsed.spend_key_hash.size(),
        data + keys_offset + parsed.spend_key_hash.size() + pq::MLKEM768_PUBKEY_SIZE);
    address = std::move(parsed);
    return true;
}

} // namespace pqct
