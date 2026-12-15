// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/commitment.h>

#include <pqct/poseidon2.h>

namespace pqct {

Commitment CommitAmount(const Goldilocks& amount, const Goldilocks& blinding)
{
    const std::array<Goldilocks, Poseidon2::RATE> rate = {
        Goldilocks::FromU64(PQCT_DOMAIN_COMMIT_V1),
        amount,
        blinding,
        Goldilocks::FromU64(1), // fixed padding
    };
    const std::array<Goldilocks, Poseidon2::RATE> digest = Poseidon2::Compress(rate);
    return Commitment{digest};
}

std::array<unsigned char, PQCT_COMMITMENT_BYTES> Commitment::Serialize() const
{
    std::array<unsigned char, PQCT_COMMITMENT_BYTES> bytes{};
    for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
        const auto word_bytes = lanes[word].ToLittleEndian();
        for (size_t i = 0; i < word_bytes.size(); ++i) {
            bytes[word * 8 + i] = word_bytes[i];
        }
    }
    return bytes;
}

bool Commitment::Deserialize(const unsigned char* data, size_t len, Commitment& out)
{
    if (data == nullptr || len != PQCT_COMMITMENT_BYTES) {
        return false;
    }
    Commitment result;
    for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
        if (!Goldilocks::FromLittleEndian(data + word * 8, 8, result.lanes[word])) {
            return false;
        }
    }
    out = result;
    return true;
}

} // namespace pqct
