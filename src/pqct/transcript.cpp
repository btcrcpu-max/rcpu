// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/transcript.h>

#include <crypto/sha256.h>

namespace pqct {
namespace {

void AppendU64(std::vector<unsigned char>& out, uint64_t value)
{
    for (size_t i = 0; i < 8; ++i) {
        out.push_back(static_cast<unsigned char>((value >> (8 * i)) & 0xFF));
    }
}

uint64_t ReadU64(const unsigned char* data)
{
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) {
        value |= static_cast<uint64_t>(data[i]) << (8 * i);
    }
    return value;
}

} // namespace

Transcript::Transcript(std::string_view domain)
{
    static constexpr unsigned char kProtocolTag[] = "PQCT_TRANSCRIPT_V1";
    Absorb(kProtocolTag, sizeof(kProtocolTag) - 1);
    Absorb(reinterpret_cast<const unsigned char*>(domain.data()), domain.size());
}

void Transcript::Absorb(const unsigned char* data, size_t len)
{
    AppendU64(m_buffer, static_cast<uint64_t>(len));
    if (len != 0) {
        m_buffer.insert(m_buffer.end(), data, data + len);
    }
}

void Transcript::Absorb(const Goldilocks& value)
{
    const auto bytes = value.ToLittleEndian();
    Absorb(bytes.data(), bytes.size());
}

void Transcript::Absorb(const Hash256& digest)
{
    Absorb(digest.data(), digest.size());
}

Hash256 Transcript::SqueezeHash(std::string_view label)
{
    std::vector<unsigned char> input = m_buffer;
    AppendU64(input, static_cast<uint64_t>(label.size()));
    input.insert(input.end(),
                 reinterpret_cast<const unsigned char*>(label.data()),
                 reinterpret_cast<const unsigned char*>(label.data()) + label.size());
    AppendU64(input, m_counter++);

    CSHA256 hasher;
    hasher.Write(input.data(), input.size());
    Hash256 digest;
    hasher.Finalize(digest.data());
    return digest;
}

uint64_t Transcript::SqueezeU64(std::string_view label)
{
    const Hash256 digest = SqueezeHash(label);
    return ReadU64(digest.data());
}

Goldilocks Transcript::SqueezeField(std::string_view label)
{
    while (true) {
        const Hash256 digest = SqueezeHash(label);
        const uint64_t word = ReadU64(digest.data());
        if (word < Goldilocks::MODULUS) {
            return Goldilocks::FromU64(word);
        }
    }
}

} // namespace pqct
