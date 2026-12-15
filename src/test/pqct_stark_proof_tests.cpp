// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/stark.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>

namespace {

struct LegacyFixture {
    pqct::PqctStatement statement;
    pqct::PqctWitness witness;
};

pqct::Hash256 TestSeed()
{
    constexpr unsigned char seed[] = "pqct-stark-proof-test-seed";
    return pqct::Sha256(seed, sizeof(seed) - 1);
}

LegacyFixture MakeFixture()
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    LegacyFixture fixture;
    fixture.statement.fee = 100;
    fixture.statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(1000), Goldilocks::FromU64(11)));
    fixture.statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(2000), Goldilocks::FromU64(12)));
    fixture.statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(2500), Goldilocks::FromU64(13)));
    fixture.statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(400), Goldilocks::FromU64(14)));

    fixture.witness.input_amounts = {Goldilocks::FromU64(1000), Goldilocks::FromU64(2000)};
    fixture.witness.input_blindings = {Goldilocks::FromU64(11), Goldilocks::FromU64(12)};
    fixture.witness.output_amounts = {Goldilocks::FromU64(2500), Goldilocks::FromU64(400)};
    fixture.witness.output_blindings = {Goldilocks::FromU64(13), Goldilocks::FromU64(14)};
    return fixture;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_stark_proof_tests)

BOOST_AUTO_TEST_CASE(stark_proof_accepts_valid_statement)
{
    auto fixture = MakeFixture();
    const pqct::Hash256 seed_a = TestSeed();
    pqct::Hash256 seed_b = seed_a;
    seed_b[0] ^= 0x01;

    pqct::PqctStarkProof proof;
    BOOST_REQUIRE(pqct::ProvePqctStark(fixture.statement, fixture.witness, seed_a, proof));
    BOOST_CHECK_EQUAL(proof.trace_length, 128U);
    BOOST_CHECK_EQUAL(proof.spots.size(), 64U);
    BOOST_CHECK(pqct::VerifyPqctStark(fixture.statement, proof));

    pqct::PqctStarkProof second;
    BOOST_REQUIRE(pqct::ProvePqctStark(fixture.statement, fixture.witness, seed_b, second));
    BOOST_CHECK(pqct::VerifyPqctStark(fixture.statement, second));
    BOOST_CHECK(proof.trace_root != second.trace_root);
}

BOOST_AUTO_TEST_CASE(stark_proof_accepts_single_input)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    pqct::PqctStatement statement;
    statement.fee = 100;
    statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(100), Goldilocks::FromU64(1)));

    pqct::PqctWitness witness;
    witness.input_amounts = {Goldilocks::FromU64(100)};
    witness.input_blindings = {Goldilocks::FromU64(1)};

    pqct::PqctStarkProof proof;
    BOOST_REQUIRE(pqct::ProvePqctStark(statement, witness, TestSeed(), proof));
    BOOST_CHECK(pqct::VerifyPqctStark(statement, proof));
}

BOOST_AUTO_TEST_CASE(stark_proof_random_instances)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    uint64_t state = 0x9E3779B97F4A7C15ULL;
    auto next = [&state]() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return state;
    };

    for (size_t instance = 0; instance < 2; ++instance) {
        const uint64_t input_a = (next() >> 16) % (uint64_t{1} << 32);
        const uint64_t input_b = (next() >> 16) % (uint64_t{1} << 32);
        const uint64_t fee = (next() >> 16) % (uint64_t{1} << 16);
        if (input_a + input_b < fee) {
            continue;
        }
        const uint64_t output = input_a + input_b - fee;
        const uint64_t blind_a = next() % 1000003;
        const uint64_t blind_b = next() % 1000003;
        const uint64_t blind_out = next() % 1000003;

        pqct::PqctStatement statement;
        statement.fee = fee;
        statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(input_a), Goldilocks::FromU64(blind_a)));
        statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(input_b), Goldilocks::FromU64(blind_b)));
        statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(output), Goldilocks::FromU64(blind_out)));

        pqct::PqctWitness witness;
        witness.input_amounts = {Goldilocks::FromU64(input_a), Goldilocks::FromU64(input_b)};
        witness.input_blindings = {Goldilocks::FromU64(blind_a), Goldilocks::FromU64(blind_b)};
        witness.output_amounts = {Goldilocks::FromU64(output)};
        witness.output_blindings = {Goldilocks::FromU64(blind_out)};

        pqct::PqctStarkProof proof;
        BOOST_REQUIRE(pqct::ProvePqctStark(statement, witness, TestSeed(), proof));
        BOOST_CHECK(pqct::VerifyPqctStark(statement, proof));
    }
}

BOOST_AUTO_TEST_CASE(stark_proof_rejects_mutations)
{
    auto fixture = MakeFixture();
    pqct::PqctStarkProof proof;
    BOOST_REQUIRE(pqct::ProvePqctStark(fixture.statement, fixture.witness, TestSeed(), proof));
    BOOST_REQUIRE(pqct::VerifyPqctStark(fixture.statement, proof));

    {
        auto bad = proof;
        bad.trace_root[0] ^= 0x01;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.quotient_root[0] ^= 0x01;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.l_root[0] ^= 0x01;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.spots[0].trace_here[0] += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.spots[0].trace_next[0] += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.spots[0].quotient += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.spots[0].l_value += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.spots[0].index ^= 1;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.fri.final_value += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad = proof;
        bad.fri.num_queries = 1;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad));
    }
    {
        auto bad_statement = fixture.statement;
        bad_statement.fee += 1;
        BOOST_CHECK(!pqct::VerifyPqctStark(bad_statement, proof));
    }
    {
        auto bad_statement = fixture.statement;
        bad_statement.inputs[0].lanes[0] += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(bad_statement, proof));
    }
}

BOOST_AUTO_TEST_CASE(stark_proof_rejects_invalid_witness)
{
    auto fixture = MakeFixture();
    fixture.witness.output_amounts[0] += pqct::Goldilocks::FromU64(1);
    // The commitment no longer matches, and the balance is broken.
    pqct::PqctStarkProof proof;
    BOOST_CHECK(!pqct::ProvePqctStark(fixture.statement, fixture.witness, TestSeed(), proof));
}

BOOST_AUTO_TEST_CASE(stark_proof_rejects_empty_statement)
{
    pqct::PqctStatement statement;
    pqct::PqctWitness witness;
    pqct::PqctStarkProof proof;
    BOOST_CHECK(!pqct::ProvePqctStark(statement, witness, TestSeed(), proof));
    BOOST_CHECK(!pqct::VerifyPqctStark(statement, proof));
}

BOOST_AUTO_TEST_SUITE_END()
