// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/address.h>

#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pqct/merkle.h>

#include <cstring>
#include <utility>
#include <vector>

namespace pqct {
namespace {

static constexpr unsigned char ADDRESS_MAGIC[8] = {'P', 'Q', 'C', 'T', 'A', 'D', 'D', 'R'};
static constexpr unsigned char SCRIPT_MAGIC[4] = {'P', 'Q', 'C', 'T'};
static constexpr size_t ADDRESS_CHECKSUM_SIZE{32};
static constexpr size_t ADDRESS_SIZE{
    sizeof(ADDRESS_MAGIC) + 1 + pq::MLDSA65_PUBKEY_SIZE +
    pq::MLKEM768_PUBKEY_SIZE + ADDRESS_CHECKSUM_SIZE};
static constexpr size_t SCRIPT_PUBKEY_SIZE{
    sizeof(SCRIPT_MAGIC) + 1 + pq::MLDSA65_PUBKEY_SIZE + pq::MLKEM768_PUBKEY_SIZE};

} // namespace

bool IsValidPqctAddress(const PqctAddress& address)
{
    return address.version == PQCT_ADDRESS_VERSION &&
           address.spend_public_key.size() == pq::MLDSA65_PUBKEY_SIZE &&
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
    encoded.insert(encoded.end(), address.spend_public_key.begin(),
                   address.spend_public_key.end());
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
    parsed.spend_public_key.assign(data + keys_offset,
                                   data + keys_offset + pq::MLDSA65_PUBKEY_SIZE);
    parsed.note_public_key.assign(data + keys_offset + pq::MLDSA65_PUBKEY_SIZE,
                                  data + keys_offset + pq::MLDSA65_PUBKEY_SIZE +
                                      pq::MLKEM768_PUBKEY_SIZE);

    const Hash256 checksum = Sha256(data, len - ADDRESS_CHECKSUM_SIZE);
    if (std::memcmp(checksum.data(), data + len - ADDRESS_CHECKSUM_SIZE,
                    ADDRESS_CHECKSUM_SIZE) != 0) {
        return false;
    }
    address = std::move(parsed);
    return true;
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
    script.insert(script.end(), address.spend_public_key.begin(),
                  address.spend_public_key.end());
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
    parsed.spend_public_key.assign(data + keys_offset,
                                   data + keys_offset + pq::MLDSA65_PUBKEY_SIZE);
    parsed.note_public_key.assign(data + keys_offset + pq::MLDSA65_PUBKEY_SIZE,
                                  data + keys_offset + pq::MLDSA65_PUBKEY_SIZE +
                                      pq::MLKEM768_PUBKEY_SIZE);
    address = std::move(parsed);
    return true;
}

} // namespace pqct
