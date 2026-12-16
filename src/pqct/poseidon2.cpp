// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/poseidon2.h>

#include <cassert>

namespace pqct {
namespace {

// Goldilocks width-8 Poseidon2 constants, generated with the Grain LFSR
// parameters: field_type=1, alpha=7, n=64, t=8, RF=8, RP=22.
// Source: Plonky3 goldilocks/src/poseidon2.rs (GOLDILOCKS_POSEIDON2_RC_8_*).
constexpr uint64_t RC_INITIAL[4][8] = {
    {
        0xdd5743e7f2a5a5d9ULL, 0xcb3a864e58ada44bULL, 0xffa2449ed32f8cdcULL, 0x42025f65d6bd13eeULL,
        0x7889175e25506323ULL, 0x34b98bb03d24b737ULL, 0xbdcc535ecc4faa2aULL, 0x5b20ad869fc0d033ULL,
    },
    {
        0xf1dda5b9259dfcb4ULL, 0x27515210be112d59ULL, 0x4227d1718c766c3fULL, 0x26d333161a5bd794ULL,
        0x49b938957bf4b026ULL, 0x4a56b5938b213669ULL, 0x1120426b48c8353dULL, 0x6b323c3f10a56cadULL,
    },
    {
        0xce57d6245ddca6b2ULL, 0xb1fc8d402bba1eb1ULL, 0xb5c5096ca959bd04ULL, 0x6db55cd306d31f7fULL,
        0xc49d293a81cb9641ULL, 0x1ce55a4fe979719fULL, 0xa92e60a9d178a4d1ULL, 0x002cc64973bcfd8cULL,
    },
    {
        0xcea721cce82fb11bULL, 0xe5b55eb8098ece81ULL, 0x4e30525c6f1ddd66ULL, 0x43c6702827070987ULL,
        0xaca68430a7b5762aULL, 0x3674238634df9c93ULL, 0x88cee1c825e33433ULL, 0xde99ae8d74b57176ULL,
    },
};

constexpr uint64_t RC_FINAL[4][8] = {
    {
        0x014ef1197d341346ULL, 0x9725e20825d07394ULL, 0xfdb25aef2c5bae3bULL, 0xbe5402dc598c971eULL,
        0x93a5711f04cdca3dULL, 0xc45a9a5b2f8fb97bULL, 0xfe8946a924933545ULL, 0x2af997a27369091cULL,
    },
    {
        0xaa62c88e0b294011ULL, 0x058eb9d810ce9f74ULL, 0xb3cb23eced349ae4ULL, 0xa3648177a77b4a84ULL,
        0x43153d905992d95dULL, 0xf4e2a97cda44aa4bULL, 0x5baa2702b908682fULL, 0x082923bdf4f750d1ULL,
    },
    {
        0x98ae09a325893803ULL, 0xf8a6475077968838ULL, 0xceb0735bf00b2c5fULL, 0x0a1a5d953888e072ULL,
        0x2fcb190489f94475ULL, 0xb5be06270dec69fcULL, 0x739cb934b09acf8bULL, 0x537750b75ec7f25bULL,
    },
    {
        0xe9dd318bae1f3961ULL, 0xf7462137299efe1aULL, 0xb1f6b8eee9adb940ULL, 0xbdebcc8a809dfe6bULL,
        0x40fc1f791b178113ULL, 0x3ac1c3362d014864ULL, 0x9a016184bdb8aebaULL, 0x95f2394459fbc25eULL,
    },
};

constexpr uint64_t RC_INTERNAL[22] = {
    0x488897d85ff51f56ULL, 0x1140737ccb162218ULL, 0xa7eeb9215866ed35ULL, 0x9bd2976fee49fcc9ULL,
    0xc0c8f0de580a3fccULL, 0x4fb2dae6ee8fc793ULL, 0x343a89f35f37395bULL, 0x223b525a77ca72c8ULL,
    0x56ccb62574aaa918ULL, 0xc4d507d8027af9edULL, 0xa080673cf0b7e95cULL, 0xf0184884eb70dcf8ULL,
    0x044f10b0cb3d5c69ULL, 0xe9e3f7993938f186ULL, 0x1b761c80e772f459ULL, 0x606cec607a1b5facULL,
    0x14a0c2e1d45f03cdULL, 0x4eace8855398574fULL, 0xf905ca7103eff3e6ULL, 0xf8c8f8d20862c059ULL,
    0xb524fe8bdd678e5aULL, 0xfbb7865901a1ec41ULL,
};

// The diagonal of the width-8 internal matrix (1 + diag).
constexpr uint64_t INTERNAL_DIAG[8] = {
    0xfffffffeffffffffULL, // -2
    0x0000000000000001ULL, // 1
    0x0000000000000002ULL, // 2
    0x7fffffff80000001ULL, // 1/2
    0x0000000000000003ULL, // 3
    0x7fffffff80000000ULL, // -1/2
    0xfffffffefffffffeULL, // -3
    0xfffffffefffffffdULL, // -4
};

Goldilocks Sbox(const Goldilocks& x)
{
    const Goldilocks x2 = x * x;
    const Goldilocks x4 = x2 * x2;
    return x4 * x2 * x;
}

/** The 4x4 MDS matrix used by the external layer. */
void ApplyMat4(Goldilocks* x)
{
    const Goldilocks x0 = x[0];
    const Goldilocks x1 = x[1];
    const Goldilocks x2 = x[2];
    const Goldilocks x3 = x[3];

    const Goldilocks t01 = x0 + x1;
    const Goldilocks t23 = x2 + x3;
    const Goldilocks t0123 = t01 + t23;
    const Goldilocks t01123 = t0123 + x1;
    const Goldilocks t01233 = t0123 + x3;

    const Goldilocks new0 = t01123 + t01;
    const Goldilocks new1 = t01123 + x2 + x2;
    const Goldilocks new2 = t01233 + t23;
    const Goldilocks new3 = t01233 + x0 + x0;

    x[0] = new0;
    x[1] = new1;
    x[2] = new2;
    x[3] = new3;
}

void MdsLightPermutation(std::array<Goldilocks, Poseidon2::WIDTH>& state)
{
    ApplyMat4(&state[0]);
    ApplyMat4(&state[4]);

    std::array<Goldilocks, 4> sums{};
    for (size_t i = 0; i < 4; ++i) {
        sums[i] = state[i] + state[i + 4];
    }
    for (size_t i = 0; i < Poseidon2::WIDTH; ++i) {
        state[i] += sums[i % 4];
    }
}

void AddRoundConstantAndSbox(Goldilocks& value, const Goldilocks& round_constant)
{
    value += round_constant;
    value = Sbox(value);
}

void InternalLinearLayer(std::array<Goldilocks, Poseidon2::WIDTH>& state)
{
    const std::array<Goldilocks, Poseidon2::WIDTH> old = state;
    Goldilocks sum = old[0];
    for (size_t i = 1; i < Poseidon2::WIDTH; ++i) {
        sum += old[i];
    }
    for (size_t i = 0; i < Poseidon2::WIDTH; ++i) {
        state[i] = sum + old[i] * Goldilocks::FromU64(INTERNAL_DIAG[i]);
    }
}

} // namespace

Poseidon2::State Poseidon2::ApplyStep(const State& input, size_t step)
{
    assert(step < TRACE_STEPS);
    State state = input;
    if (step == 0) {
        MdsLightPermutation(state);
        return state;
    }
    if (step <= FULL_ROUNDS / 2) {
        const auto& round = RC_INITIAL[step - 1];
        for (size_t i = 0; i < WIDTH; ++i) {
            AddRoundConstantAndSbox(state[i], Goldilocks::FromU64(round[i]));
        }
        MdsLightPermutation(state);
        return state;
    }
    if (step < FULL_ROUNDS / 2 + 1 + PARTIAL_ROUNDS) {
        const uint64_t round_constant = RC_INTERNAL[step - (FULL_ROUNDS / 2 + 1)];
        AddRoundConstantAndSbox(state[0], Goldilocks::FromU64(round_constant));
        InternalLinearLayer(state);
        return state;
    }
    const auto& round = RC_FINAL[step - (FULL_ROUNDS / 2 + 1 + PARTIAL_ROUNDS)];
    for (size_t i = 0; i < WIDTH; ++i) {
        AddRoundConstantAndSbox(state[i], Goldilocks::FromU64(round[i]));
    }
    MdsLightPermutation(state);
    return state;
}

Poseidon2::Trace Poseidon2::PermuteWithTrace(const State& input)
{
    Trace trace;
    trace.states[0] = input;
    for (size_t step = 0; step < TRACE_STEPS; ++step) {
        trace.states[step + 1] = ApplyStep(trace.states[step], step);
    }
    return trace;
}

void Poseidon2::Permute(State& state)
{
    const Trace trace = PermuteWithTrace(state);
    state = trace.states.back();
}

std::array<Goldilocks, Poseidon2::RATE> Poseidon2::Compress(const std::array<Goldilocks, RATE>& rate)
{
    std::array<Goldilocks, WIDTH> state{};
    for (size_t i = 0; i < RATE; ++i) {
        state[i] = rate[i];
    }
    Permute(state);
    return {state[0], state[1], state[2], state[3]};
}

} // namespace pqct
