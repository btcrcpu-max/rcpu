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
    static constexpr size_t TRACE_STATES = 2 + FULL_ROUNDS + PARTIAL_ROUNDS;
    static constexpr size_t TRACE_STEPS = TRACE_STATES - 1;

    using State = std::array<Goldilocks, WIDTH>;

    /**
     * The 32 states of one permutation:
     *   state 0: input
     *   state 1: after the initial MDS layer
     *   states 2..5: after the four initial full rounds
     *   states 6..27: after the 22 partial rounds
     *   states 28..31: after the four terminal full rounds
     */
    struct Trace {
        std::array<State, TRACE_STATES> states;
    };

    static void Permute(State& state);
    static Trace PermuteWithTrace(const State& input);

    /**
     * Apply one trace step:
     *   step 0: initial MDS linear layer
     *   step 1..4: initial full rounds
     *   step 5..26: partial rounds
     *   step 27..30: terminal full rounds
     */
    static State ApplyStep(const State& input, size_t step);

    /**
     * Initialize capacity to zero, absorb the four rate words, permute once,
     * and squeeze the first four words.
     */
    static std::array<Goldilocks, RATE> Compress(const std::array<Goldilocks, RATE>& rate);
};

} // namespace pqct

#endif // RCPU_PQCT_POSEIDON2_H
