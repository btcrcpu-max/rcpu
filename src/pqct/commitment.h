// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_COMMITMENT_H
#define RCPU_PQCT_COMMITMENT_H

#include <pqct/goldilocks.h>
#include <pqct/params.h>

#include <array>
#include <cstddef>

namespace pqct {

/**
 * A 256-bit hash-based amount commitment: four Goldilocks lanes.
 *
 * This is not an additively homomorphic commitment. The balance equation is
 * checked by opening amounts inside the future STARK, not by adding
 * commitments.
 */
struct Commitment {
    std::array<Goldilocks, PQCT_COMMITMENT_WORDS> lanes{};

    std::array<unsigned char, PQCT_COMMITMENT_BYTES> Serialize() const;
    static bool Deserialize(const unsigned char* data, size_t len, Commitment& out);

    friend bool operator==(const Commitment& lhs, const Commitment& rhs) { return lhs.lanes == rhs.lanes; }
    friend bool operator!=(const Commitment& lhs, const Commitment& rhs) { return !(lhs == rhs); }
};

/**
 * Commit to an amount and blinding with the one-block domain-separated
 * Poseidon2 compression:
 *
 *   Compress([DOMAIN_COMMIT_V1, amount, blinding, 1])
 *
 * The caller is responsible for keeping the blinding secret and unique.
 * Amount bounds are enforced by the future STARK, not by this function.
 */
Commitment CommitAmount(const Goldilocks& amount, const Goldilocks& blinding);

} // namespace pqct

#endif // RCPU_PQCT_COMMITMENT_H
