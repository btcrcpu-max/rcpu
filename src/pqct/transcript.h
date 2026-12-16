// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_TRANSCRIPT_H
#define RCPU_PQCT_TRANSCRIPT_H

#include <pqct/goldilocks.h>
#include <pqct/merkle.h>

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace pqct {

/**
 * A SHA-256-backed Fiat-Shamir transcript.
 *
 * Every variable-length byte string is length-prefixed before absorption.
 * Squeezes are domain-separated by their label and by a deterministic
 * counter. This is deliberately simple; it is not a general-purpose
 * transcript format and its encoding must be frozen before consensus use.
 */
class Transcript
{
public:
    explicit Transcript(std::string_view domain);

    void Absorb(const unsigned char* data, size_t len);
    void Absorb(const Goldilocks& value);
    void Absorb(const Hash256& digest);

    Hash256 SqueezeHash(std::string_view label);
    uint64_t SqueezeU64(std::string_view label);
    Goldilocks SqueezeField(std::string_view label);

private:
    std::vector<unsigned char> m_buffer;
    uint64_t m_counter{0};
};

} // namespace pqct

#endif // RCPU_PQCT_TRANSCRIPT_H
