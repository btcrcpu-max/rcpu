// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/goldilocks.h>

namespace pqct {
namespace {

struct U128 {
    uint64_t lo;
    uint64_t hi;
};

/** Portable 64x64 -> 128-bit multiplication using 32-bit limbs. */
U128 Multiply64(uint64_t a, uint64_t b)
{
    const uint64_t a0 = a & 0xFFFFFFFFULL;
    const uint64_t a1 = a >> 32;
    const uint64_t b0 = b & 0xFFFFFFFFULL;
    const uint64_t b1 = b >> 32;

    const uint64_t p00 = a0 * b0;
    const uint64_t p01 = a0 * b1;
    const uint64_t p10 = a1 * b0;
    const uint64_t p11 = a1 * b1;

    const uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);
    const uint64_t lo = (p00 & 0xFFFFFFFFULL) | (mid << 32);
    const uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return {lo, hi};
}

/** Reduce a 128-bit value with 2^64 == 2^32 - 1 (mod p). */
uint64_t Reduce128(uint64_t lo, uint64_t hi)
{
    const uint64_t hi_hi = hi >> 32;
    const uint64_t hi_lo = hi & Goldilocks::EPSILON;

    uint64_t t0 = lo - hi_hi;
    if (lo < hi_hi) {
        // The true value is t0 - 2^64 == t0 - EPSILON (mod p).
        t0 -= Goldilocks::EPSILON;
    }

    // hi_lo and EPSILON are both < 2^32, so this product fits in uint64_t.
    const uint64_t t1 = hi_lo * Goldilocks::EPSILON;
    uint64_t t2 = t0 + t1;
    if (t2 < t0) {
        // The true sum is t2 + 2^64 == t2 + EPSILON (mod p).
        t2 += Goldilocks::EPSILON;
    }

    if (t2 >= Goldilocks::MODULUS) {
        t2 -= Goldilocks::MODULUS;
    }
    return t2;
}

} // namespace

Goldilocks Goldilocks::FromU64(uint64_t value)
{
    // Since 2p > 2^64, every uint64_t is either already canonical or p too high.
    if (value >= MODULUS) {
        value -= MODULUS;
    }
    return FromReduced(value);
}

bool Goldilocks::FromCanonicalU64(uint64_t value, Goldilocks& out)
{
    if (value >= MODULUS) {
        return false;
    }
    out = FromReduced(value);
    return true;
}

Goldilocks& Goldilocks::operator+=(const Goldilocks& rhs)
{
    uint64_t sum = m_value + rhs.m_value;
    if (sum < m_value) {
        // The integer sum exceeded 2^64. 2^64 == EPSILON (mod p).
        sum += EPSILON;
    }
    if (sum >= MODULUS) {
        sum -= MODULUS;
    }
    m_value = sum;
    return *this;
}

Goldilocks& Goldilocks::operator-=(const Goldilocks& rhs)
{
    uint64_t difference = m_value - rhs.m_value;
    if (m_value < rhs.m_value) {
        difference += MODULUS;
    }
    m_value = difference;
    return *this;
}

Goldilocks& Goldilocks::operator*=(const Goldilocks& rhs)
{
    const U128 product = Multiply64(m_value, rhs.m_value);
    m_value = Reduce128(product.lo, product.hi);
    return *this;
}

Goldilocks operator-(const Goldilocks& value)
{
    if (value.IsZero()) {
        return value;
    }
    return Goldilocks::FromReduced(Goldilocks::MODULUS - value.Value());
}

Goldilocks Goldilocks::Pow(uint64_t exponent) const
{
    Goldilocks result = FromU64(1);
    Goldilocks base = *this;
    while (exponent != 0) {
        if ((exponent & 1) != 0) {
            result *= base;
        }
        base *= base;
        exponent >>= 1;
    }
    return result;
}

Goldilocks Goldilocks::Inverse() const
{
    // p - 2 = 0xFFFFFFFEFFFFFFFF.
    return Pow(MODULUS - 2);
}

std::array<unsigned char, 8> Goldilocks::ToLittleEndian() const
{
    std::array<unsigned char, 8> bytes{};
    for (size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<unsigned char>((m_value >> (8 * i)) & 0xFF);
    }
    return bytes;
}

bool Goldilocks::FromLittleEndian(const unsigned char* data, size_t len, Goldilocks& out)
{
    if (data == nullptr || len != 8) {
        return false;
    }
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) {
        value |= static_cast<uint64_t>(data[i]) << (8 * i);
    }
    return FromCanonicalU64(value, out);
}

} // namespace pqct
