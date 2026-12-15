// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_GOLDILOCKS_H
#define RCPU_PQCT_GOLDILOCKS_H

#include <pqct/params.h>

#include <array>
#include <cstddef>
#include <cstdint>

namespace pqct {

/**
 * An element of the Goldilocks field GF(2^64 - 2^32 + 1).
 *
 * The value is always stored as the canonical representative in [0, p).
 * Multiplication uses a portable 64x64 -> 128-bit product and the Goldilocks
 * identity 2^64 == 2^32 - 1 (mod p); no compiler-specific 128-bit type is
 * required.
 */
class Goldilocks
{
public:
    static constexpr uint64_t MODULUS = GOLDILOCKS_MODULUS;
    static constexpr uint64_t EPSILON = GOLDILOCKS_EPSILON;

    constexpr Goldilocks() = default;

    /** Reduce an arbitrary 64-bit integer into the field. */
    static Goldilocks FromU64(uint64_t value);

    /**
     * Parse a canonical value. Returns false for values in [p, 2^64).
     * Use this for consensus-sensitive deserialization.
     */
    static bool FromCanonicalU64(uint64_t value, Goldilocks& out);

    uint64_t Value() const { return m_value; }
    bool IsZero() const { return m_value == 0; }

    Goldilocks& operator+=(const Goldilocks& rhs);
    Goldilocks& operator-=(const Goldilocks& rhs);
    Goldilocks& operator*=(const Goldilocks& rhs);

    friend Goldilocks operator+(Goldilocks lhs, const Goldilocks& rhs) { return lhs += rhs; }
    friend Goldilocks operator-(Goldilocks lhs, const Goldilocks& rhs) { return lhs -= rhs; }
    friend Goldilocks operator*(Goldilocks lhs, const Goldilocks& rhs) { return lhs *= rhs; }
    friend Goldilocks operator-(const Goldilocks& value);

    friend bool operator==(const Goldilocks& lhs, const Goldilocks& rhs) { return lhs.m_value == rhs.m_value; }
    friend bool operator!=(const Goldilocks& lhs, const Goldilocks& rhs) { return !(lhs == rhs); }

    /** Square-and-multiply; exponent is an ordinary uint64_t, not a field element. */
    Goldilocks Pow(uint64_t exponent) const;

    /** Fermat inverse. Returns zero for the zero element. */
    Goldilocks Inverse() const;

    /** Little-endian canonical 8-byte encoding. */
    std::array<unsigned char, 8> ToLittleEndian() const;

    /** Parse exactly 8 little-endian bytes and reject non-canonical values. */
    static bool FromLittleEndian(const unsigned char* data, size_t len, Goldilocks& out);

private:
    explicit constexpr Goldilocks(uint64_t value) : m_value(value) {}
    static Goldilocks FromReduced(uint64_t value) { return Goldilocks{value}; }

    uint64_t m_value{0};
};

} // namespace pqct

#endif // RCPU_PQCT_GOLDILOCKS_H
