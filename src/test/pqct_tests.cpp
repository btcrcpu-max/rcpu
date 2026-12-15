// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/commitment.h>
#include <pqct/goldilocks.h>
#include <pqct/params.h>
#include <pqct/poseidon2.h>
#include <pqct/statement.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <utility>

BOOST_AUTO_TEST_SUITE(pqct_tests)

BOOST_AUTO_TEST_CASE(goldilocks_basic_arithmetic)
{
    using pqct::Goldilocks;

    BOOST_CHECK_EQUAL(Goldilocks::FromU64(0).Value(), 0U);
    BOOST_CHECK_EQUAL(Goldilocks::FromU64(1).Value(), 1U);
    BOOST_CHECK_EQUAL((Goldilocks::FromU64(2) + Goldilocks::FromU64(3)).Value(), 5U);
    BOOST_CHECK_EQUAL((Goldilocks::FromU64(5) - Goldilocks::FromU64(3)).Value(), 2U);
    BOOST_CHECK_EQUAL((Goldilocks::FromU64(7) * Goldilocks::FromU64(6)).Value(), 42U);
    BOOST_CHECK_EQUAL(Goldilocks::FromU64(Goldilocks::MODULUS).Value(), 0U);
}

BOOST_AUTO_TEST_CASE(goldilocks_edge_arithmetic)
{
    using pqct::Goldilocks;

    const Goldilocks p_minus_one = Goldilocks::FromU64(Goldilocks::MODULUS - 1);
    const Goldilocks one = Goldilocks::FromU64(1);

    BOOST_CHECK_EQUAL((p_minus_one + one).Value(), 0U);
    BOOST_CHECK_EQUAL((Goldilocks::FromU64(0) - one).Value(), Goldilocks::MODULUS - 1);
    BOOST_CHECK_EQUAL((-p_minus_one).Value(), 1U);

    // 2^32 * 2^32 = 2^64 == 2^32 - 1 (mod p).
    const Goldilocks two_pow_32 = Goldilocks::FromU64(1ULL << 32);
    BOOST_CHECK_EQUAL((two_pow_32 * two_pow_32).Value(), (1ULL << 32) - 1);

    // (p - 1)^2 == 1.
    BOOST_CHECK_EQUAL((p_minus_one * p_minus_one).Value(), 1U);
}

BOOST_AUTO_TEST_CASE(goldilocks_inverse)
{
    using pqct::Goldilocks;

    for (const uint64_t value : {uint64_t{1}, uint64_t{2}, uint64_t{3}, uint64_t{123456789}, Goldilocks::MODULUS - 1}) {
        const Goldilocks element = Goldilocks::FromU64(value);
        BOOST_CHECK_EQUAL((element * element.Inverse()).Value(), 1U);
    }
    BOOST_CHECK_EQUAL(Goldilocks::FromU64(0).Inverse().Value(), 0U);
}

#if defined(__SIZEOF_INT128__)
BOOST_AUTO_TEST_CASE(goldilocks_mul_matches_naive_u128)
{
    using pqct::Goldilocks;

    uint64_t state = 0xDEADBEEFCAFEBABEULL;
    for (size_t i = 0; i < 4096; ++i) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        const uint64_t a = state % Goldilocks::MODULUS;
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        const uint64_t b = state % Goldilocks::MODULUS;

        const unsigned __int128 product = static_cast<unsigned __int128>(a) * b;
        const uint64_t expected = static_cast<uint64_t>(product % Goldilocks::MODULUS);
        const uint64_t actual = (Goldilocks::FromU64(a) * Goldilocks::FromU64(b)).Value();
        BOOST_CHECK_EQUAL(actual, expected);
    }
}
#endif

BOOST_AUTO_TEST_CASE(goldilocks_serialization)
{
    using pqct::Goldilocks;

    const Goldilocks element = Goldilocks::FromU64(0x0123456789ABCDEFULL);
    const auto bytes = element.ToLittleEndian();
    Goldilocks parsed;
    BOOST_CHECK(Goldilocks::FromLittleEndian(bytes.data(), bytes.size(), parsed));
    BOOST_CHECK_EQUAL(parsed.Value(), element.Value());

    std::array<unsigned char, 8> noncanonical{};
    const uint64_t modulus = Goldilocks::MODULUS;
    for (size_t i = 0; i < 8; ++i) {
        noncanonical[i] = static_cast<unsigned char>((modulus >> (8 * i)) & 0xFF);
    }
    BOOST_CHECK(!Goldilocks::FromLittleEndian(noncanonical.data(), noncanonical.size(), parsed));
}

BOOST_AUTO_TEST_CASE(poseidon2_goldilocks_width8_kat)
{
    using pqct::Goldilocks;
    using pqct::Poseidon2;

    std::array<Goldilocks, Poseidon2::WIDTH> state{};
    for (size_t i = 0; i < state.size(); ++i) {
        state[i] = Goldilocks::FromU64(i);
    }

    // KAT from Plonky3 goldilocks/src/poseidon2.rs,
    // test_default_goldilocks_poseidon2_width_8.
    constexpr uint64_t expected[Poseidon2::WIDTH] = {
        0x020cf04a1b214d14ULL,
        0x84e14aaaeacaed25ULL,
        0x1ae0f640e81c7457ULL,
        0xa4d204cbaeb0d8a5ULL,
        0x0cf637b627b3a7ffULL,
        0x788d304d948b486bULL,
        0x7327133ea1949af4ULL,
        0xf415abb924da395bULL,
    };

    Poseidon2::Permute(state);
    for (size_t i = 0; i < state.size(); ++i) {
        BOOST_CHECK_EQUAL(state[i].Value(), expected[i]);
    }
}

BOOST_AUTO_TEST_CASE(commitment_is_deterministic_and_binds_both_inputs)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    const Goldilocks amount = Goldilocks::FromU64(100);
    const Goldilocks blinding = Goldilocks::FromU64(7);

    const auto first = CommitAmount(amount, blinding);
    const auto second = CommitAmount(amount, blinding);
    BOOST_CHECK(first == second);

    BOOST_CHECK(CommitAmount(amount, blinding) != CommitAmount(Goldilocks::FromU64(101), blinding));
    BOOST_CHECK(CommitAmount(amount, blinding) != CommitAmount(amount, Goldilocks::FromU64(8)));
    BOOST_CHECK(CommitAmount(Goldilocks::FromU64(1), Goldilocks::FromU64(2)) !=
                CommitAmount(Goldilocks::FromU64(2), Goldilocks::FromU64(1)));

    // Domain-separated construction must not collapse the zero input to the
    // identity permutation or to a bare [amount, blinding] compression.
    BOOST_CHECK(CommitAmount(Goldilocks::FromU64(0), Goldilocks::FromU64(0)).lanes[0].Value() != 0U);
}

BOOST_AUTO_TEST_CASE(commitment_v1_test_vector)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    // CommitAmount(100, 7), serialized little-endian. This locks the domain
    // tag, padding, rate layout, and output-lane order.
    constexpr unsigned char expected[pqct::PQCT_COMMITMENT_BYTES] = {
        0xe6, 0x25, 0x9a, 0x7e, 0xda, 0xb5, 0xe7, 0x0a,
        0xe6, 0xbc, 0xf1, 0xb9, 0xb3, 0xcd, 0x84, 0xe6,
        0xc1, 0x4d, 0x9c, 0xfa, 0xb6, 0x5c, 0xea, 0x61,
        0x8f, 0xa3, 0x9d, 0xa6, 0x87, 0x5a, 0x5a, 0xc2,
    };
    const auto bytes = CommitAmount(Goldilocks::FromU64(100), Goldilocks::FromU64(7)).Serialize();
    for (size_t i = 0; i < bytes.size(); ++i) {
        BOOST_CHECK_EQUAL(bytes[i], expected[i]);
    }
}

BOOST_AUTO_TEST_CASE(commitment_serialization_roundtrip)
{
    using pqct::CommitAmount;
    using pqct::Commitment;
    using pqct::Goldilocks;

    const Commitment commitment = CommitAmount(Goldilocks::FromU64(500), Goldilocks::FromU64(12345));
    const auto bytes = commitment.Serialize();
    BOOST_CHECK_EQUAL(bytes.size(), pqct::PQCT_COMMITMENT_BYTES);

    Commitment parsed;
    BOOST_CHECK(Commitment::Deserialize(bytes.data(), bytes.size(), parsed));
    BOOST_CHECK(parsed == commitment);

    std::array<unsigned char, pqct::PQCT_COMMITMENT_BYTES> noncanonical{};
    const uint64_t modulus = Goldilocks::MODULUS;
    for (size_t i = 0; i < 8; ++i) {
        noncanonical[i] = static_cast<unsigned char>((modulus >> (8 * i)) & 0xFF);
    }
    BOOST_CHECK(!Commitment::Deserialize(noncanonical.data(), noncanonical.size(), parsed));
}

BOOST_AUTO_TEST_CASE(poseidon2_trace_matches_permutation)
{
    using pqct::Goldilocks;
    using pqct::Poseidon2;

    Poseidon2::State input{};
    for (size_t i = 0; i < input.size(); ++i) {
        input[i] = Goldilocks::FromU64(i);
    }

    const Poseidon2::Trace trace = Poseidon2::PermuteWithTrace(input);
    BOOST_CHECK(trace.states.front() == input);

    Poseidon2::State permuted = input;
    Poseidon2::Permute(permuted);
    BOOST_CHECK(trace.states.back() == permuted);
}

BOOST_AUTO_TEST_CASE(pqct_statement_accepts_valid_witness)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;
    using pqct::PqctStatement;
    using pqct::PqctValidationError;
    using pqct::PqctWitness;
    using pqct::ValidatePqctWitness;

    PqctStatement statement;
    statement.fee = 100;
    statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(1000), Goldilocks::FromU64(11)));
    statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(2000), Goldilocks::FromU64(12)));
    statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(2500), Goldilocks::FromU64(13)));
    statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(400), Goldilocks::FromU64(14)));

    PqctWitness witness;
    witness.input_amounts = {Goldilocks::FromU64(1000), Goldilocks::FromU64(2000)};
    witness.input_blindings = {Goldilocks::FromU64(11), Goldilocks::FromU64(12)};
    witness.output_amounts = {Goldilocks::FromU64(2500), Goldilocks::FromU64(400)};
    witness.output_blindings = {Goldilocks::FromU64(13), Goldilocks::FromU64(14)};

    PqctValidationError error = PqctValidationError::BalanceMismatch;
    BOOST_CHECK(ValidatePqctWitness(statement, witness, error));
    BOOST_CHECK(error == PqctValidationError::None);
    BOOST_CHECK_EQUAL(pqct::PqctValidationErrorString(error), "none");
}

BOOST_AUTO_TEST_CASE(pqct_statement_rejects_invalid_witnesses)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;
    using pqct::PqctStatement;
    using pqct::PqctValidationError;
    using pqct::PqctWitness;
    using pqct::ValidatePqctWitness;

    auto make_valid = []() {
        PqctStatement statement;
        statement.fee = 100;
        statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(1000), Goldilocks::FromU64(11)));
        statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(900), Goldilocks::FromU64(12)));
        PqctWitness witness;
        witness.input_amounts = {Goldilocks::FromU64(1000)};
        witness.input_blindings = {Goldilocks::FromU64(11)};
        witness.output_amounts = {Goldilocks::FromU64(900)};
        witness.output_blindings = {Goldilocks::FromU64(12)};
        return std::make_pair(statement, witness);
    };

    PqctValidationError error;
    {
        auto [statement, witness] = make_valid();
        statement.fee = pqct::PQCT_MAX_FEE;
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::FeeOutOfRange);
    }
    {
        auto [statement, witness] = make_valid();
        witness.input_amounts[0] = Goldilocks::FromU64(pqct::PQCT_MAX_AMOUNT);
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::AmountOutOfRange);
    }
    {
        auto [statement, witness] = make_valid();
        witness.input_blindings[0] += Goldilocks::FromU64(1);
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::InputCommitmentMismatch);
    }
    {
        auto [statement, witness] = make_valid();
        witness.output_blindings[0] += Goldilocks::FromU64(1);
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::OutputCommitmentMismatch);
    }
    {
        auto [statement, witness] = make_valid();
        witness.output_amounts[0] += Goldilocks::FromU64(1);
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::OutputCommitmentMismatch);
    }
    {
        auto [statement, witness] = make_valid();
        statement.fee += 1;
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::BalanceMismatch);
    }
    {
        auto [statement, witness] = make_valid();
        witness.output_amounts.pop_back();
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::WitnessSizeMismatch);
    }
    {
        auto [statement, witness] = make_valid();
        statement.inputs.resize(pqct::PQCT_MAX_INPUTS + 1);
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::TooManyInputs);
    }
    {
        auto [statement, witness] = make_valid();
        statement.outputs.resize(pqct::PQCT_MAX_OUTPUTS + 1);
        BOOST_CHECK(!ValidatePqctWitness(statement, witness, error));
        BOOST_CHECK(error == PqctValidationError::TooManyOutputs);
    }
}

BOOST_AUTO_TEST_CASE(pqct_statement_boundary_amounts)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;
    using pqct::PqctStatement;
    using pqct::PqctValidationError;
    using pqct::PqctWitness;
    using pqct::ValidatePqctWitness;

    const uint64_t maximum = pqct::PQCT_MAX_AMOUNT - 1;
    PqctStatement statement;
    statement.fee = maximum;
    statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(maximum), Goldilocks::FromU64(1)));
    statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(0), Goldilocks::FromU64(2)));

    PqctWitness witness;
    witness.input_amounts = {Goldilocks::FromU64(maximum)};
    witness.input_blindings = {Goldilocks::FromU64(1)};
    witness.output_amounts = {Goldilocks::FromU64(0)};
    witness.output_blindings = {Goldilocks::FromU64(2)};

    PqctValidationError error;
    BOOST_CHECK(ValidatePqctWitness(statement, witness, error));
    BOOST_CHECK(error == PqctValidationError::None);
}

BOOST_AUTO_TEST_SUITE_END()
