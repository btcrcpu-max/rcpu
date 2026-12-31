// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/stark.h>
#include <pqct/stark_serialize.h>
#include <primitives/transaction.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <utility>

#include <util/strencodings.h>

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

pqct::PqctTxContext MakeContext(const pqct::PqctStatement& statement)
{
    constexpr unsigned char chain[] = "pqct-test-chain";
    pqct::PqctTxContext context;
    context.version = pqct::PQCT_TX_VERSION;
    context.chain_id = pqct::Sha256(chain, sizeof(chain) - 1);
    context.lock_time = 0;
    context.fee = statement.fee;
    for (const pqct::Commitment& commitment : statement.outputs) {
        pqct::PqctTxOutput output;
        output.commitment = commitment;
        context.outputs.push_back(output);
    }
    for (size_t i = 0; i < statement.inputs.size(); ++i) {
        const std::string label = "pqct-test-input-" + std::to_string(i);
        pqct::PqctInputRef input;
        input.outpoint.txid = pqct::Sha256(
            reinterpret_cast<const unsigned char*>(label.data()), label.size());
        input.outpoint.vout = static_cast<uint32_t>(i);
        input.sequence = 0xFFFFFFFEU;
        context.inputs.push_back(input);
    }
    return context;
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
    const auto context = MakeContext(fixture.statement);
    const pqct::Hash256 seed_a = TestSeed();
    pqct::Hash256 seed_b = seed_a;
    seed_b[0] ^= 0x01;

    pqct::PqctStarkProof proof;
    BOOST_REQUIRE(pqct::ProvePqctStark(fixture.statement, fixture.witness, context, seed_a, proof));
    BOOST_CHECK_EQUAL(proof.trace_length, 128U);
    BOOST_CHECK_EQUAL(proof.queries.size(), 26U);
    BOOST_CHECK(pqct::VerifyPqctStark(fixture.statement, context, proof));

    auto bad_context = context;
    bad_context.chain_id[0] ^= 0x01;
    BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, bad_context, proof));

    pqct::PqctStarkProof second;
    BOOST_REQUIRE(pqct::ProvePqctStark(fixture.statement, fixture.witness, context, seed_b, second));
    BOOST_CHECK(pqct::VerifyPqctStark(fixture.statement, context, second));
    BOOST_CHECK(proof.trace_root != second.trace_root);

    const std::vector<unsigned char> bytes = pqct::SerializePqctStarkProof(proof);
    BOOST_CHECK(!bytes.empty());
    BOOST_CHECK_LE(bytes.size(), MAX_PQCT_PROOF_BYTES);
    BOOST_TEST_MESSAGE("serialized PQ CT STARK proof bytes: " << bytes.size());

    pqct::PqctStarkProof parsed;
    BOOST_REQUIRE(pqct::DeserializePqctStarkProof(bytes.data(), bytes.size(), parsed));
    BOOST_CHECK_EQUAL(parsed.trace_length, proof.trace_length);
    BOOST_CHECK(parsed.trace_root == proof.trace_root);
    BOOST_CHECK(pqct::VerifyPqctStark(fixture.statement, context, parsed));

    auto truncated = bytes;
    truncated.pop_back();
    BOOST_CHECK(!pqct::DeserializePqctStarkProof(truncated.data(), truncated.size(), parsed));

    auto trailing = bytes;
    trailing.push_back(0);
    BOOST_CHECK(!pqct::DeserializePqctStarkProof(trailing.data(), trailing.size(), parsed));

    auto bad_magic = bytes;
    bad_magic[0] ^= 0x01;
    BOOST_CHECK(!pqct::DeserializePqctStarkProof(bad_magic.data(), bad_magic.size(), parsed));

    // PQCTSTK4 header: magic, trace length, unique hash count, then the hash
    // table. The first trace_here field follows the roots and query header.
    uint32_t unique_hashes = 0;
    for (size_t i = 0; i < 4; ++i) {
        unique_hashes |= static_cast<uint32_t>(bytes[12 + i]) << (8 * i);
    }
    const size_t first_field_offset = 44 + static_cast<size_t>(unique_hashes) * 32;
    auto noncanonical = bytes;
    const uint64_t modulus = pqct::Goldilocks::MODULUS;
    for (size_t i = 0; i < 8; ++i) {
        noncanonical[first_field_offset + i] =
            static_cast<unsigned char>((modulus >> (8 * i)) & 0xFF);
    }
    BOOST_CHECK(!pqct::DeserializePqctStarkProof(noncanonical.data(), noncanonical.size(), parsed));

    // A hash table with duplicate entries is not canonical.
    if (unique_hashes > 1) {
        auto duplicate = bytes;
        std::memcpy(duplicate.data() + 16 + 32, duplicate.data() + 16, 32);
        BOOST_CHECK(!pqct::DeserializePqctStarkProof(duplicate.data(), duplicate.size(), parsed));
    }

    // References must introduce new table entries in first-occurrence order.
    if (unique_hashes > 1) {
        auto unordered = bytes;
        const size_t first_root_ref = 16 + static_cast<size_t>(unique_hashes) * 32;
        unordered[first_root_ref] = 1;
        BOOST_CHECK(!pqct::DeserializePqctStarkProof(unordered.data(), unordered.size(), parsed));
    }
}

BOOST_AUTO_TEST_CASE(stark_v5_parallel_proof_and_serialization)
{
    auto fixture = MakeFixture();
    const auto context = MakeContext(fixture.statement);
    pqct::PqctStarkProofV5 proof;
    BOOST_REQUIRE(pqct::ProvePqctStarkV5(fixture.statement, fixture.witness,
                                         context, TestSeed(), proof));
    BOOST_CHECK_EQUAL(proof.first.trace_length, 128U);
    BOOST_CHECK_EQUAL(proof.second.trace_length, 128U);
    BOOST_CHECK(proof.first.trace_root != proof.second.trace_root);
    BOOST_CHECK(pqct::VerifyPqctStarkV5(fixture.statement, context, proof));

    // Reusing the first proof for the second independent domain must fail.
    auto duplicated = proof;
    duplicated.second = proof.first;
    BOOST_CHECK(!pqct::VerifyPqctStarkV5(fixture.statement, context, duplicated));

    // Swapping the independent domains must also fail.
    auto swapped = proof;
    std::swap(swapped.first, swapped.second);
    BOOST_CHECK(!pqct::VerifyPqctStarkV5(fixture.statement, context, swapped));

    auto bad_context = context;
    bad_context.chain_id[0] ^= 0x01;
    BOOST_CHECK(!pqct::VerifyPqctStarkV5(fixture.statement, bad_context, proof));

    const std::vector<unsigned char> bytes = pqct::SerializePqctStarkProofV5(proof);
    BOOST_CHECK_LE(bytes.size(), MAX_PQCT_PROOF_BYTES);
    BOOST_TEST_MESSAGE("serialized PQ CT STARK v5 proof bytes: " << bytes.size());

    pqct::PqctStarkProofV5 parsed;
    BOOST_REQUIRE(pqct::DeserializePqctStarkProofV5(bytes.data(), bytes.size(), parsed));
    BOOST_CHECK(pqct::VerifyPqctStarkV5(fixture.statement, context, parsed));

    auto truncated = bytes;
    truncated.pop_back();
    BOOST_CHECK(!pqct::DeserializePqctStarkProofV5(truncated.data(), truncated.size(), parsed));

    auto trailing = bytes;
    trailing.push_back(0);
    BOOST_CHECK(!pqct::DeserializePqctStarkProofV5(trailing.data(), trailing.size(), parsed));

    auto bad_magic = bytes;
    bad_magic[0] ^= 0x01;
    BOOST_CHECK(!pqct::DeserializePqctStarkProofV5(bad_magic.data(), bad_magic.size(), parsed));

    auto bad_first = proof;
    bad_first.first.l_root[0] ^= 0x01;
    BOOST_CHECK(!pqct::VerifyPqctStarkV5(fixture.statement, context, bad_first));
}

BOOST_AUTO_TEST_CASE(v5_cost_measurement)
{
    auto fixture = MakeFixture();
    const auto context = MakeContext(fixture.statement);
    const auto seed = TestSeed();

    const auto t0 = std::chrono::steady_clock::now();
    pqct::PqctStarkProof v4;
    BOOST_REQUIRE(pqct::ProvePqctStark(fixture.statement, fixture.witness,
                                       context, seed, v4));
    const auto t1 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(pqct::VerifyPqctStark(fixture.statement, context, v4));
    const auto t2 = std::chrono::steady_clock::now();

    pqct::PqctStarkProofV5 v5;
    BOOST_REQUIRE(pqct::ProvePqctStarkV5(fixture.statement, fixture.witness,
                                         context, seed, v5));
    const auto t3 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(pqct::VerifyPqctStarkV5(fixture.statement, context, v5));
    const auto t4 = std::chrono::steady_clock::now();

    const auto v4_bytes = pqct::SerializePqctStarkProof(v4);
    const auto v5_bytes = pqct::SerializePqctStarkProofV5(v5);
    const auto ms = [](auto begin, auto end) {
        return std::chrono::duration<double, std::milli>(end - begin).count();
    };
    BOOST_TEST_MESSAGE("v4 prove_ms=" << ms(t0, t1)
                       << " verify_ms=" << ms(t1, t2)
                       << " proof_bytes=" << v4_bytes.size());
    BOOST_TEST_MESSAGE("v5 prove_ms=" << ms(t2, t3)
                       << " verify_ms=" << ms(t3, t4)
                       << " proof_bytes=" << v5_bytes.size());
}

BOOST_AUTO_TEST_CASE(v5_max_shape_proof_size)
{
    pqct::PqctStatement statement;
    pqct::PqctWitness witness;
    statement.fee = 50;
    for (size_t i = 0; i < pqct::PQCT_MAX_INPUTS; ++i) {
        statement.inputs.push_back(pqct::CommitAmount(
            pqct::Goldilocks::FromU64(2), pqct::Goldilocks::FromU64(100 + i)));
        witness.input_amounts.push_back(pqct::Goldilocks::FromU64(2));
        witness.input_blindings.push_back(pqct::Goldilocks::FromU64(100 + i));
    }
    for (size_t i = 0; i < pqct::PQCT_MAX_OUTPUTS; ++i) {
        statement.outputs.push_back(pqct::CommitAmount(
            pqct::Goldilocks::FromU64(1), pqct::Goldilocks::FromU64(200 + i)));
        witness.output_amounts.push_back(pqct::Goldilocks::FromU64(1));
        witness.output_blindings.push_back(pqct::Goldilocks::FromU64(200 + i));
    }
    const auto context = MakeContext(statement);
    pqct::PqctStarkProofV5 proof;
    BOOST_REQUIRE(pqct::ProvePqctStarkV5(statement, witness, context, TestSeed(), proof));
    BOOST_CHECK(pqct::VerifyPqctStarkV5(statement, context, proof));
    const auto bytes = pqct::SerializePqctStarkProofV5(proof);
    BOOST_CHECK_LE(bytes.size(), MAX_PQCT_PROOF_BYTES);
    BOOST_TEST_MESSAGE("v5 max-shape proof bytes: " << bytes.size());
}

BOOST_AUTO_TEST_CASE(v5_withdraw_zero_blinding_output)
{
    pqct::PqctStatement statement;
    pqct::PqctWitness witness;
    statement.fee = 1;
    statement.inputs.push_back(pqct::CommitAmount(
        pqct::Goldilocks::FromU64(10), pqct::Goldilocks::FromU64(11)));
    witness.input_amounts.push_back(pqct::Goldilocks::FromU64(10));
    witness.input_blindings.push_back(pqct::Goldilocks::FromU64(11));
    // A transparent output can be represented as a zero-blinding public
    // commitment; the verifier reconstructs it from the explicit output amount.
    statement.outputs.push_back(pqct::CommitAmount(
        pqct::Goldilocks::FromU64(4), pqct::Goldilocks::FromU64(0)));
    witness.output_amounts.push_back(pqct::Goldilocks::FromU64(4));
    witness.output_blindings.push_back(pqct::Goldilocks::FromU64(0));
    statement.outputs.push_back(pqct::CommitAmount(
        pqct::Goldilocks::FromU64(5), pqct::Goldilocks::FromU64(12)));
    witness.output_amounts.push_back(pqct::Goldilocks::FromU64(5));
    witness.output_blindings.push_back(pqct::Goldilocks::FromU64(12));

    const auto context = MakeContext(statement);
    pqct::PqctStarkProofV5 proof;
    BOOST_REQUIRE(pqct::ProvePqctStarkV5(statement, witness, context, TestSeed(), proof));
    BOOST_CHECK(pqct::VerifyPqctStarkV5(statement, context, proof));
}

BOOST_AUTO_TEST_CASE(stark_proof_rejects_oversized_hash_table_prefix)
{
    // M-1: a short packet must not cause the decoder to allocate a hash table
    // sized from an attacker-controlled count. The decoder now checks the
    // remaining byte count before resizing any hash/query/final-layer vector.
    std::vector<unsigned char> header(16, 0);
    std::memcpy(header.data(), "PQCTSTK4", 8);
    header[8] = 0x80; // trace_length = 128 (LE)
    header[12] = 0x00;
    header[13] = 0x00;
    header[14] = 0x04; // unique_hash_count = 0x00040000 (MAX_UNIQUE_HASHES)
    header[15] = 0x00;
    pqct::PqctStarkProof parsed;
    BOOST_CHECK(!pqct::DeserializePqctStarkProof(header.data(), header.size(), parsed));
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

    const auto context = MakeContext(statement);
    pqct::PqctStarkProof proof;
    BOOST_REQUIRE(pqct::ProvePqctStark(statement, witness, context, TestSeed(), proof));
    BOOST_CHECK(pqct::VerifyPqctStark(statement, context, proof));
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

        const auto context = MakeContext(statement);
        pqct::PqctStarkProof proof;
        BOOST_REQUIRE(pqct::ProvePqctStark(statement, witness, context, TestSeed(), proof));
        BOOST_CHECK(pqct::VerifyPqctStark(statement, context, proof));
    }
}

BOOST_AUTO_TEST_CASE(stark_proof_rejects_mutations)
{
    auto fixture = MakeFixture();
    const auto context = MakeContext(fixture.statement);
    pqct::PqctStarkProof proof;
    BOOST_REQUIRE(pqct::ProvePqctStark(fixture.statement, fixture.witness, context, TestSeed(), proof));
    BOOST_REQUIRE(pqct::VerifyPqctStark(fixture.statement, context, proof));

    {
        auto bad = proof;
        bad.trace_root[0] ^= 0x01;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.quotient_root[0] ^= 0x01;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.l_root[0] ^= 0x01;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.queries[0].trace_here[0] += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.queries[0].trace_next[0] += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.queries[0].quotient += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.fri.queries[0].layers[0].first += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.queries[0].index ^= 1;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.fri.final_value += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad = proof;
        bad.fri.num_queries = 1;
        BOOST_CHECK(!pqct::VerifyPqctStark(fixture.statement, context, bad));
    }
    {
        auto bad_statement = fixture.statement;
        bad_statement.fee += 1;
        BOOST_CHECK(!pqct::VerifyPqctStark(bad_statement, context, proof));
    }
    {
        auto bad_statement = fixture.statement;
        bad_statement.inputs[0].lanes[0] += pqct::Goldilocks::FromU64(1);
        BOOST_CHECK(!pqct::VerifyPqctStark(bad_statement, context, proof));
    }
}

BOOST_AUTO_TEST_CASE(stark_proof_rejects_invalid_witness)
{
    auto fixture = MakeFixture();
    fixture.witness.output_amounts[0] += pqct::Goldilocks::FromU64(1);
    // The commitment no longer matches, and the balance is broken.
    const auto context = MakeContext(fixture.statement);
    pqct::PqctStarkProof proof;
    BOOST_CHECK(!pqct::ProvePqctStark(fixture.statement, fixture.witness, context, TestSeed(), proof));
}

BOOST_AUTO_TEST_CASE(stark_proof_rejects_empty_statement)
{
    pqct::PqctStatement statement;
    pqct::PqctWitness witness;
    const auto context = MakeContext(statement);
    pqct::PqctStarkProof proof;
    BOOST_CHECK(!pqct::ProvePqctStark(statement, witness, context, TestSeed(), proof));
    BOOST_CHECK(!pqct::VerifyPqctStark(statement, context, proof));
}

BOOST_AUTO_TEST_CASE(v5_reference_fixture)
{
    // Optional full v5 fixture for the independent Python STARK verifier.
    const char* path = std::getenv("RCPU_STARK_V5_FIXTURE");
    if (path == nullptr || *path == '\0') return;

    auto fixture = MakeFixture();
    auto context = MakeContext(fixture.statement);
    context.version = pqct::PQCT_V5_TX_VERSION;
    pqct::PqctStarkProofV5 proof;
    BOOST_REQUIRE(pqct::ProvePqctStarkV5(fixture.statement, fixture.witness, context, TestSeed(), proof));
    const auto proof_bytes = pqct::SerializePqctStarkProofV5(proof);
    BOOST_REQUIRE(!proof_bytes.empty());

    std::ofstream out(path);
    BOOST_REQUIRE(out.good());
    const auto write_commitments = [&out](const std::vector<pqct::Commitment>& commitments) {
        out << "[";
        for (size_t i = 0; i < commitments.size(); ++i) {
            if (i != 0) out << ",";
            out << "[";
            for (size_t word = 0; word < pqct::PQCT_COMMITMENT_WORDS; ++word) {
                if (word != 0) out << ",";
                out << commitments[i].lanes[word].Value();
            }
            out << "]";
        }
        out << "]";
    };
    out << "{\"statement\":{\"fee\":" << fixture.statement.fee << ",\"inputs\":";
    write_commitments(fixture.statement.inputs);
    out << ",\"outputs\":";
    write_commitments(fixture.statement.outputs);
    out << "},\"context\":{\"version\":" << context.version
        << ",\"chain_id\":\"" << HexStr(context.chain_id) << "\""
        << ",\"lock_time\":" << context.lock_time
        << ",\"fee\":" << context.fee
        << ",\"inputs\":[";
    for (size_t i = 0; i < context.inputs.size(); ++i) {
        if (i != 0) out << ",";
        out << "{\"txid\":\"" << HexStr(context.inputs[i].outpoint.txid) << "\","
            << "\"vout\":" << context.inputs[i].outpoint.vout << ","
            << "\"sequence\":" << context.inputs[i].sequence << "}";
    }
    out << "],\"outputs\":[";
    for (size_t i = 0; i < context.outputs.size(); ++i) {
        if (i != 0) out << ",";
        out << "{\"commitment\":[";
        for (size_t word = 0; word < pqct::PQCT_COMMITMENT_WORDS; ++word) {
            if (word != 0) out << ",";
            out << context.outputs[i].commitment.lanes[word].Value();
        }
        out << "]}";
    }
    out << "]},\"proof_base64\":\""
        << EncodeBase64(Span<const unsigned char>{proof_bytes.data(), proof_bytes.size()})
        << "\"}";
    out.close();
}

BOOST_AUTO_TEST_SUITE_END()
