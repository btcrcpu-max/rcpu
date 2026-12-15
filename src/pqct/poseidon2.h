// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_POSEIDON2_H
#define RCPU_PQCT_POSEIDON2_H

#include <pqct/goldilocks.h>

#include <array>
#include <cstddef>

namespace pqct {

/**
 * Poseidon2 over Goldilocks, width 8.
 *
 * Parameters match the Plonky3 Goldilocks width-8 instance:
 *   RF = 8 (4 initial + 4 terminal), RP = 22, S-box x^7,
 *   rate = 4, capacity = 4.
 *
 * Compress() is a fixed one-block compression, not an arbitrary-length
 * sponge. Callers must put their domain tag and padding in the rate words.
 */
class Poseidon2
{
public:
    static constexpr size_t WIDTH = 8;
    static constexpr size_t RATE = 4;
    static constexpr size_t CAPACITY = 4;
    static constexpr size_t FULL_ROUNDS = 8;
    static constexpr size_t PARTIAL_ROUNDS = 22;

    static void Permute(std::array<Goldilocks, WIDTH>& state);

    /**
     * Initialize capacity to zero, absorb the four rate words, permute once,
     * and squeeze the first four words.
     */
    static std::array<Goldilocks, RATE> Compress(const std::array<Goldilocks, RATE>& rate);
};

} // namespace pqct

#endif // RCPU_PQCT_POSEIDON2_H
