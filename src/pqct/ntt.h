// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_NTT_H
#define RCPU_PQCT_NTT_H

#include <pqct/goldilocks.h>

#include <cstddef>
#include <vector>

namespace pqct {

/** A multiplicative generator of the Goldilocks field. */
static constexpr uint64_t GOLDILOCKS_GENERATOR = 7;

/**
 * Return the primitive `order`-th root of unity, 7^((p-1)/order).
 * `order` must be a power of two not larger than 2^32.
 */
Goldilocks RootOfUnity(size_t order);

/**
 * In-place radix-2 NTT. The input size must be a power of two.
 * `inverse` performs the inverse transform and scales by 1/n.
 */
void Ntt(std::vector<Goldilocks>& values, bool inverse);

/** Ordinary polynomial convolution using a power-of-two NTT. */
std::vector<Goldilocks> Convolve(const std::vector<Goldilocks>& a,
                                 const std::vector<Goldilocks>& b);

/** Interpolate values on a power-of-two subgroup and return coefficients. */
std::vector<Goldilocks> Interpolate(const std::vector<Goldilocks>& values);

/**
 * Evaluate coefficients at `shift * omega^i` for i in [0, domain_size),
 * where omega is the primitive domain_size-th root of unity. Coefficients
 * shorter than domain_size are zero-padded.
 */
std::vector<Goldilocks> EvaluateOnCoset(const std::vector<Goldilocks>& coefficients,
                                        size_t domain_size,
                                        const Goldilocks& shift);

/** Evaluate a polynomial at an arbitrary field point with Horner's rule. */
Goldilocks EvaluatePolynomial(const std::vector<Goldilocks>& coefficients,
                              const Goldilocks& x);

} // namespace pqct

#endif // RCPU_PQCT_NTT_H
