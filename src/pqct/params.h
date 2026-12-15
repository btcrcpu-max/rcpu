// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_PARAMS_H
#define RCPU_PQCT_PARAMS_H

#include <cstddef>
#include <cstdint>

namespace pqct {

/** Goldilocks prime: 2^64 - 2^32 + 1. */
static constexpr uint64_t GOLDILOCKS_MODULUS = 0xFFFFFFFF00000001ULL;

/**
 * The value of 2^64 modulo the Goldilocks prime: 2^32 - 1.
 *
 * Used by the field reduction and by the no-wrap argument in the PQ CT
 * specification.
 */
static constexpr uint64_t GOLDILOCKS_EPSILON = 0xFFFFFFFFULL;

/** Every PQ CT amount is strictly below 2^56. */
static constexpr uint64_t PQCT_AMOUNT_BITS = 56;
static constexpr uint64_t PQCT_MAX_AMOUNT = uint64_t{1} << PQCT_AMOUNT_BITS;

/** The public fee is also strictly below 2^56. */
static constexpr uint64_t PQCT_MAX_FEE = uint64_t{1} << PQCT_AMOUNT_BITS;

/** Transaction-level limits to be enforced by the verifier, not by the AIR. */
static constexpr size_t PQCT_MAX_INPUTS = 50;
static constexpr size_t PQCT_MAX_OUTPUTS = 50;

/** A commitment is four Goldilocks words (256 bits). */
static constexpr size_t PQCT_COMMITMENT_WORDS = 4;
static constexpr size_t PQCT_COMMITMENT_BYTES = PQCT_COMMITMENT_WORDS * 8;

/**
 * The no-wrap budget: both sides of the balance equation must be strictly
 * below the field modulus. This is what makes modular equality equivalent to
 * integer equality, so the circuit does not need 64-bit limb carries.
 */
static_assert(PQCT_MAX_INPUTS * PQCT_MAX_AMOUNT < GOLDILOCKS_MODULUS,
              "input side must not wrap the Goldilocks field");
static_assert(PQCT_MAX_OUTPUTS * PQCT_MAX_AMOUNT + PQCT_MAX_FEE < GOLDILOCKS_MODULUS,
              "output side plus fee must not wrap the Goldilocks field");
static_assert(PQCT_COMMITMENT_BYTES == 32, "commitment serialization is 32 bytes");

/** Domain tag for the first commitment construction. */
static constexpr uint64_t PQCT_DOMAIN_COMMIT_V1 = 1;

} // namespace pqct

#endif // RCPU_PQCT_PARAMS_H
