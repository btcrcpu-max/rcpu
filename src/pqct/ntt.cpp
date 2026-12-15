// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/ntt.h>

#include <cassert>
#include <utility>

namespace pqct {
namespace {

bool IsPowerOfTwo(size_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

} // namespace

Goldilocks RootOfUnity(size_t order)
{
    assert(IsPowerOfTwo(order));
    assert(order <= (size_t{1} << 32));
    if (order == 1) {
        return Goldilocks::FromU64(1);
    }
    const uint64_t exponent = (Goldilocks::MODULUS - 1) / order;
    return Goldilocks::FromU64(GOLDILOCKS_GENERATOR).Pow(exponent);
}

void Ntt(std::vector<Goldilocks>& values, bool inverse)
{
    const size_t n = values.size();
    assert(IsPowerOfTwo(n));
    if (n == 1) {
        return;
    }

    for (size_t i = 1, j = 0; i < n; ++i) {
        size_t bit = n >> 1;
        for (; (j & bit) != 0; bit >>= 1) {
            j ^= bit;
        }
        j ^= bit;
        if (i < j) {
            std::swap(values[i], values[j]);
        }
    }

    for (size_t len = 2; len <= n; len <<= 1) {
        Goldilocks root = RootOfUnity(len);
        if (inverse) {
            root = root.Inverse();
        }
        for (size_t start = 0; start < n; start += len) {
            Goldilocks step = Goldilocks::FromU64(1);
            const size_t half = len >> 1;
            for (size_t j = 0; j < half; ++j) {
                const Goldilocks even = values[start + j];
                const Goldilocks odd = values[start + j + half] * step;
                values[start + j] = even + odd;
                values[start + j + half] = even - odd;
                step *= root;
            }
        }
    }

    if (inverse) {
        const Goldilocks scale = Goldilocks::FromU64(n).Inverse();
        for (Goldilocks& value : values) {
            value *= scale;
        }
    }
}

std::vector<Goldilocks> Convolve(const std::vector<Goldilocks>& a,
                                 const std::vector<Goldilocks>& b)
{
    if (a.empty() || b.empty()) {
        return {};
    }

    const size_t result_size = a.size() + b.size() - 1;
    size_t n = 1;
    while (n < result_size) {
        n <<= 1;
    }

    std::vector<Goldilocks> fa(n);
    std::vector<Goldilocks> fb(n);
    for (size_t i = 0; i < a.size(); ++i) {
        fa[i] = a[i];
    }
    for (size_t i = 0; i < b.size(); ++i) {
        fb[i] = b[i];
    }

    Ntt(fa, false);
    Ntt(fb, false);
    for (size_t i = 0; i < n; ++i) {
        fa[i] *= fb[i];
    }
    Ntt(fa, true);
    fa.resize(result_size);
    return fa;
}

std::vector<Goldilocks> Interpolate(const std::vector<Goldilocks>& values)
{
    std::vector<Goldilocks> coefficients = values;
    Ntt(coefficients, true);
    return coefficients;
}

std::vector<Goldilocks> EvaluateOnCoset(const std::vector<Goldilocks>& coefficients,
                                        size_t domain_size,
                                        const Goldilocks& shift)
{
    assert(IsPowerOfTwo(domain_size));
    assert(coefficients.size() <= domain_size);
    std::vector<Goldilocks> evaluations(domain_size);
    Goldilocks shift_power = Goldilocks::FromU64(1);
    for (size_t i = 0; i < coefficients.size(); ++i) {
        evaluations[i] = coefficients[i] * shift_power;
        shift_power *= shift;
    }
    Ntt(evaluations, false);
    return evaluations;
}

Goldilocks EvaluatePolynomial(const std::vector<Goldilocks>& coefficients,
                              const Goldilocks& x)
{
    Goldilocks result = Goldilocks::FromU64(0);
    for (auto it = coefficients.rbegin(); it != coefficients.rend(); ++it) {
        result = result * x + *it;
    }
    return result;
}

} // namespace pqct
