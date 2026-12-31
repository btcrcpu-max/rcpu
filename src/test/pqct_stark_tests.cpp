// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/fri.h>
#include <pqct/goldilocks.h>
#include <pqct/merkle.h>
#include <pqct/ntt.h>
#include <pqct/transcript.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::vector<pqct::Goldilocks> EvaluatePolynomial(const std::vector<pqct::Goldilocks>& coefficients,
                                                 size_t domain_size)
{
    std::vector<pqct::Goldilocks> evaluations(domain_size);
    for (size_t i = 0; i < coefficients.size() && i < domain_size; ++i) {
        evaluations[i] = coefficients[i];
    }
    pqct::Ntt(evaluations, false);
    return evaluations;
}

std::string HexBytes(const unsigned char* data, size_t len)
{
    static constexpr char DIGITS[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(DIGITS[data[i] >> 4]);
        out.push_back(DIGITS[data[i] & 0x0F]);
    }
    return out;
}

std::string HexHash(const pqct::Hash256& hash)
{
    return HexBytes(hash.data(), hash.size());
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_stark_tests)

BOOST_AUTO_TEST_CASE(stark_coset_vanishing_polynomial_is_nonzero)
{
    using pqct::Goldilocks;

    // For x = 7 * omega^i, x^T == 1 would require 7^(T*512) == 1 because
    // omega^T has order 512. Guard the current/planned trace lengths against
    // accidentally selecting a shift that lies in the trace domain.
    const Goldilocks shift = Goldilocks::FromU64(7);
    for (const size_t trace_length : {size_t{128}, size_t{256}, size_t{512},
                                      size_t{1024}}) {
        const Goldilocks z_at_coset =
            shift.Pow(static_cast<uint64_t>(trace_length) * 512) -
            Goldilocks::FromU64(1);
        BOOST_CHECK(!z_at_coset.IsZero());
    }
}

BOOST_AUTO_TEST_CASE(sha256_known_vector)
{
    const std::string message = "abc";
    const pqct::Hash256 digest = pqct::Sha256(
        reinterpret_cast<const unsigned char*>(message.data()), message.size());

    constexpr unsigned char expected[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    for (size_t i = 0; i < digest.size(); ++i) {
        BOOST_CHECK_EQUAL(digest[i], expected[i]);
    }
}

BOOST_AUTO_TEST_CASE(ntt_roots_of_unity)
{
    using pqct::Goldilocks;
    using pqct::RootOfUnity;

    BOOST_CHECK_EQUAL(RootOfUnity(1).Value(), 1U);
    for (const size_t order : {size_t{2}, size_t{4}, size_t{8}, size_t{256}}) {
        const Goldilocks root = RootOfUnity(order);
        BOOST_CHECK_EQUAL(root.Pow(order).Value(), 1U);
        BOOST_CHECK(root.Pow(order / 2).Value() != 1U);
    }
}

BOOST_AUTO_TEST_CASE(ntt_roundtrip)
{
    using pqct::Goldilocks;
    using pqct::Ntt;

    for (const size_t size : {size_t{1}, size_t{2}, size_t{4}, size_t{8}, size_t{16}, size_t{64}}) {
        std::vector<Goldilocks> original(size);
        for (size_t i = 0; i < size; ++i) {
            original[i] = Goldilocks::FromU64(i + 1);
        }
        std::vector<Goldilocks> transformed = original;
        Ntt(transformed, false);
        Ntt(transformed, true);
        BOOST_CHECK(transformed == original);
    }
}

BOOST_AUTO_TEST_CASE(ntt_convolution_matches_naive)
{
    using pqct::Convolve;
    using pqct::Goldilocks;

    const std::vector<Goldilocks> a = {
        Goldilocks::FromU64(1), Goldilocks::FromU64(2), Goldilocks::FromU64(3)};
    const std::vector<Goldilocks> b = {
        Goldilocks::FromU64(4), Goldilocks::FromU64(5)};
    const std::vector<Goldilocks> expected = {
        Goldilocks::FromU64(4), Goldilocks::FromU64(13),
        Goldilocks::FromU64(22), Goldilocks::FromU64(15)};
    BOOST_CHECK(Convolve(a, b) == expected);

    std::vector<Goldilocks> c(17);
    std::vector<Goldilocks> d(9);
    for (size_t i = 0; i < c.size(); ++i) {
        c[i] = Goldilocks::FromU64((i * 7 + 3) % 101);
    }
    for (size_t i = 0; i < d.size(); ++i) {
        d[i] = Goldilocks::FromU64((i * 11 + 5) % 103);
    }

    std::vector<Goldilocks> naive(c.size() + d.size() - 1, Goldilocks::FromU64(0));
    for (size_t i = 0; i < c.size(); ++i) {
        for (size_t j = 0; j < d.size(); ++j) {
            naive[i + j] += c[i] * d[j];
        }
    }
    BOOST_CHECK(Convolve(c, d) == naive);
}

BOOST_AUTO_TEST_CASE(merkle_commit_open_verify)
{
    using pqct::Goldilocks;
    using pqct::HashLeaf;
    using pqct::Hash256;
    using pqct::MerkleTree;

    for (const size_t leaf_count : {size_t{1}, size_t{2}, size_t{5}, size_t{8}, size_t{13}}) {
        std::vector<Hash256> leaves;
        for (size_t i = 0; i < leaf_count; ++i) {
            leaves.push_back(HashLeaf({Goldilocks::FromU64(i), Goldilocks::FromU64(i + 100)}, 7));
        }
        const MerkleTree tree(leaves);
        for (size_t i = 0; i < leaf_count; ++i) {
            std::vector<Hash256> path;
            BOOST_REQUIRE(tree.Open(i, path));
            BOOST_CHECK(MerkleTree::Verify(tree.Root(), i, leaves[i], path));

            if (leaf_count > 1) {
                BOOST_CHECK(!MerkleTree::Verify(tree.Root(), (i + 1) % leaf_count, leaves[i], path));
            }

            Hash256 tampered = leaves[i];
            tampered[0] = static_cast<unsigned char>(tampered[0] ^ 0x01);
            BOOST_CHECK(!MerkleTree::Verify(tree.Root(), i, tampered, path));
        }
    }
}

BOOST_AUTO_TEST_CASE(merkle_leaf_domain_separation)
{
    using pqct::Goldilocks;
    using pqct::HashLeaf;

    const std::vector<Goldilocks> values = {
        Goldilocks::FromU64(1), Goldilocks::FromU64(2), Goldilocks::FromU64(3)};
    const auto first = HashLeaf(values, 1);
    const auto second = HashLeaf(values, 2);
    BOOST_CHECK(first != second);
    BOOST_CHECK(HashLeaf(values, 1) == first);
}

BOOST_AUTO_TEST_CASE(fri_accepts_low_degree_polynomial)
{
    using pqct::FriProof;
    using pqct::FriProve;
    using pqct::FriVerify;
    using pqct::Goldilocks;

    constexpr size_t domain_size = 64;
    constexpr size_t degree_bound = 8;
    constexpr size_t query_count = 8;

    std::vector<Goldilocks> low_coefficients(4);
    for (size_t i = 0; i < low_coefficients.size(); ++i) {
        low_coefficients[i] = Goldilocks::FromU64(i + 1);
    }
    const std::vector<Goldilocks> low_evaluations =
        EvaluatePolynomial(low_coefficients, domain_size);
    const FriProof low_proof = FriProve(low_evaluations, degree_bound, query_count, "pqct-fri-test");
    BOOST_CHECK(FriVerify(low_proof, "pqct-fri-test"));
    BOOST_CHECK(!FriVerify(low_proof, "pqct-fri-other-domain"));

    std::vector<Goldilocks> full_coefficients(degree_bound);
    for (size_t i = 0; i < full_coefficients.size(); ++i) {
        full_coefficients[i] = Goldilocks::FromU64(i + 1);
    }
    const std::vector<Goldilocks> full_evaluations =
        EvaluatePolynomial(full_coefficients, domain_size);
    const FriProof proof = FriProve(full_evaluations, degree_bound, query_count, "pqct-fri-test");
    BOOST_REQUIRE(FriVerify(proof, "pqct-fri-test"));
}

BOOST_AUTO_TEST_CASE(fri_binds_statement_digest)
{
    using pqct::FriProve;
    using pqct::FriVerify;
    using pqct::Goldilocks;
    using pqct::Hash256;

    constexpr size_t domain_size = 64;
    constexpr size_t degree_bound = 8;
    constexpr size_t query_count = 8;

    std::vector<Goldilocks> coefficients(degree_bound);
    for (size_t i = 0; i < coefficients.size(); ++i) {
        coefficients[i] = Goldilocks::FromU64(i + 1);
    }
    const std::vector<Goldilocks> evaluations = EvaluatePolynomial(coefficients, domain_size);

    Hash256 first{};
    first[0] = 0x01;
    Hash256 second{};
    second[0] = 0x02;

    const auto proof = FriProve(evaluations, degree_bound, query_count, "pqct-fri-test", first);
    BOOST_CHECK(FriVerify(proof, "pqct-fri-test", first));
    BOOST_CHECK(!FriVerify(proof, "pqct-fri-test"));
    BOOST_CHECK(!FriVerify(proof, "pqct-fri-test", second));
}

BOOST_AUTO_TEST_CASE(fri_rejects_tampering)
{
    using pqct::FriProof;
    using pqct::FriProve;
    using pqct::FriVerify;
    using pqct::Goldilocks;

    constexpr size_t domain_size = 64;
    constexpr size_t degree_bound = 8;
    constexpr size_t query_count = 8;

    std::vector<Goldilocks> coefficients(degree_bound);
    for (size_t i = 0; i < coefficients.size(); ++i) {
        coefficients[i] = Goldilocks::FromU64(i * 3 + 1);
    }
    const std::vector<Goldilocks> evaluations = EvaluatePolynomial(coefficients, domain_size);
    const FriProof proof = FriProve(evaluations, degree_bound, query_count, "pqct-fri-test");
    BOOST_REQUIRE(FriVerify(proof, "pqct-fri-test"));

    FriProof bad = proof;
    bad.final_value += Goldilocks::FromU64(1);
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.final_layer[0] += Goldilocks::FromU64(1);
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.final_root[0] ^= 0x01;
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    // N-9: recompute a valid terminal Merkle root but make the terminal layer
    // non-constant. The verifier must reject on the equality loop, not merely
    // because the root does not match.
    bad = proof;
    bad.final_layer[1] += Goldilocks::FromU64(1);
    {
        std::vector<pqct::Hash256> leaves;
        leaves.reserve(bad.final_layer.size());
        for (const Goldilocks& value : bad.final_layer) {
            leaves.push_back(pqct::HashLeaf(std::vector<Goldilocks>{value}, 0x46524901ULL));
        }
        bad.final_root = pqct::MerkleTree(leaves).Root();
    }
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.final_layer.pop_back();
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.final_layer.push_back(bad.final_value);
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.queries[0].layers[0].first += Goldilocks::FromU64(1);
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.queries[0].layers[0].first_path[0][0] ^= 0x01;
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.queries[0].layers[0].first_path.push_back(bad.roots[0]);
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.roots[0][0] ^= 0x01;
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.queries[0].index ^= 1;
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));

    bad = proof;
    bad.queries.pop_back();
    BOOST_CHECK(!FriVerify(bad, "pqct-fri-test"));
}

BOOST_AUTO_TEST_CASE(fri_rejects_polynomial_above_degree_bound)
{
    using pqct::FriProve;
    using pqct::FriVerify;
    using pqct::Goldilocks;

    constexpr size_t domain_size = 64;
    constexpr size_t degree_bound = 8;

    // Degree 31 is well above the degree-7 bound. Query every domain point so
    // the non-constant final layer is exposed deterministically.
    std::vector<Goldilocks> coefficients(32);
    for (size_t i = 0; i < coefficients.size(); ++i) {
        coefficients[i] = Goldilocks::FromU64(i + 1);
    }
    const std::vector<Goldilocks> evaluations = EvaluatePolynomial(coefficients, domain_size);
    const auto proof = FriProve(evaluations, degree_bound, domain_size, "pqct-fri-high-degree");
    BOOST_CHECK(!FriVerify(proof, "pqct-fri-high-degree"));
}

BOOST_AUTO_TEST_CASE(transcript_deterministic_and_domain_separated)
{
    using pqct::Goldilocks;
    using pqct::Transcript;

    Transcript first("pqct-domain");
    Transcript second("pqct-domain");
    Transcript other("pqct-other-domain");

    for (const uint64_t value : {uint64_t{1}, uint64_t{2}, uint64_t{3}}) {
        first.Absorb(Goldilocks::FromU64(value));
        second.Absorb(Goldilocks::FromU64(value));
        other.Absorb(Goldilocks::FromU64(value));
    }

    const Goldilocks f1 = first.SqueezeField("alpha");
    const Goldilocks f2 = second.SqueezeField("alpha");
    const Goldilocks f3 = other.SqueezeField("alpha");
    BOOST_CHECK(f1 == f2);
    BOOST_CHECK(f1 != f3);

    // The counter must make repeated squeezes distinct.
    BOOST_CHECK(f1 != first.SqueezeField("alpha"));

    Transcript reordered("pqct-domain");
    reordered.Absorb(Goldilocks::FromU64(3));
    reordered.Absorb(Goldilocks::FromU64(2));
    reordered.Absorb(Goldilocks::FromU64(1));
    BOOST_CHECK(f1 != reordered.SqueezeField("alpha"));
}

BOOST_AUTO_TEST_CASE(fri_reference_fixture)
{
    // Optional deterministic fixture for the independent Python FRI verifier.
    // It is only written when the environment variable is set, so normal unit
    // test runs remain side-effect free.
    const char* path = std::getenv("RCPU_FRI_FIXTURE");
    if (path == nullptr || *path == '\0') return;

    using pqct::FriProof;
    using pqct::FriProve;
    using pqct::Goldilocks;
    using pqct::Hash256;

    constexpr size_t domain_size = 64;
    constexpr size_t degree_bound = 8;
    constexpr size_t query_count = 8;
    const std::string domain = "pqct-fri-ref";
    Hash256 binding{};
    binding[0] = 0x01;

    std::vector<Goldilocks> coefficients(4);
    for (size_t i = 0; i < coefficients.size(); ++i) {
        coefficients[i] = Goldilocks::FromU64(i + 1);
    }
    const auto evaluations = EvaluatePolynomial(coefficients, domain_size);
    const FriProof proof = FriProve(evaluations, degree_bound, query_count, domain, binding);

    std::ofstream out(path);
    BOOST_REQUIRE(out.good());
    const auto write_ints = [&out](const std::vector<Goldilocks>& values) {
        out << "[";
        for (size_t i = 0; i < values.size(); ++i) {
            if (i != 0) out << ",";
            out << values[i].Value();
        }
        out << "]";
    };
    const auto write_hex_array = [&out](const std::vector<Hash256>& values) {
        out << "[";
        for (size_t i = 0; i < values.size(); ++i) {
            if (i != 0) out << ",";
            out << "\"" << HexHash(values[i]) << "\"";
        }
        out << "]";
    };

    out << "{\"domain\":\"" << domain << "\","
        << "\"binding\":\"" << HexHash(binding) << "\","
        << "\"domain_size\":" << proof.domain_size << ","
        << "\"degree_bound\":" << proof.degree_bound << ","
        << "\"num_queries\":" << proof.num_queries << ","
        << "\"roots\":";
    write_hex_array(proof.roots);
    out << ",\"final_root\":\"" << HexHash(proof.final_root) << "\","
        << "\"final_value\":" << proof.final_value.Value() << ","
        << "\"final_layer\":";
    write_ints(proof.final_layer);
    out << ",\"queries\":[";
    for (size_t i = 0; i < proof.queries.size(); ++i) {
        if (i != 0) out << ",";
        const auto& query = proof.queries[i];
        out << "{\"index\":" << query.index << ",\"layers\":[";
        for (size_t j = 0; j < query.layers.size(); ++j) {
            if (j != 0) out << ",";
            const auto& layer = query.layers[j];
            out << "{\"first\":" << layer.first.Value()
                << ",\"second\":" << layer.second.Value()
                << ",\"first_path\":";
            write_hex_array(layer.first_path);
            out << ",\"second_path\":";
            write_hex_array(layer.second_path);
            out << "}";
        }
        out << "]}";
    }
    out << "]}";
    out.close();
}

BOOST_AUTO_TEST_SUITE_END()
