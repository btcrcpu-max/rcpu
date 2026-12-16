// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mldsa65/mldsa65.h>
#include <pq/pqct_signature.h>
#include <pqct/commitment.h>
#include <pqct/merkle.h>
#include <pqct/statement.h>
#include <pqct/tx_context.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <string>

namespace {

pqct::Hash256 HashText(const std::string& text)
{
    return pqct::Sha256(reinterpret_cast<const unsigned char*>(text.data()), text.size());
}

pqct::PqctTxContext MakeContext()
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;
    using pqct::PqctInputRef;
    using pqct::PqctOutPoint;
    using pqct::PqctTxContext;
    using pqct::PqctTxOutput;

    PqctTxContext context;
    context.version = pqct::PQCT_TX_VERSION;
    context.chain_id = HashText("pqct-test-chain");
    context.lock_time = 123;
    context.fee = 10;

    PqctInputRef input;
    input.outpoint.txid = HashText("pqct-test-outpoint");
    input.outpoint.vout = 2;
    input.sequence = 0xFFFFFFFEU;
    context.inputs.push_back(input);

    PqctTxOutput first_output;
    first_output.commitment = CommitAmount(Goldilocks::FromU64(100), Goldilocks::FromU64(11));
    first_output.script_pubkey = {0x51, 0x21, 0xaa, 0xbb};
    first_output.note = {0x01, 0x02, 0x03, 0x04, 0x05};
    context.outputs.push_back(first_output);

    PqctTxOutput second_output;
    second_output.commitment = CommitAmount(Goldilocks::FromU64(50), Goldilocks::FromU64(12));
    second_output.script_pubkey = {0x51, 0x21, 0xcc, 0xdd};
    second_output.note = {0x06, 0x07, 0x08};
    context.outputs.push_back(second_output);
    return context;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_context_tests)

BOOST_AUTO_TEST_CASE(context_digest_is_deterministic_and_binds_fields)
{
    const pqct::PqctTxContext base = MakeContext();
    const pqct::Hash256 base_digest = pqct::ComputePqctContextDigest(base);
    BOOST_CHECK(pqct::ComputePqctContextDigest(base) == base_digest);

    {
        auto context = base;
        context.version = 3;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.chain_id[0] ^= 0x01;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.lock_time += 1;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.inputs[0].outpoint.txid[0] ^= 0x01;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.inputs[0].outpoint.vout += 1;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.inputs[0].sequence -= 1;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.outputs[0].commitment = pqct::CommitAmount(pqct::Goldilocks::FromU64(101),
                                                           pqct::Goldilocks::FromU64(11));
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.outputs[0].script_pubkey[0] ^= 0x01;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.outputs[0].note[0] ^= 0x01;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
    {
        auto context = base;
        context.fee += 1;
        BOOST_CHECK(pqct::ComputePqctContextDigest(context) != base_digest);
    }
}

BOOST_AUTO_TEST_CASE(proof_and_signature_hashes_are_domain_separated)
{
    const pqct::PqctTxContext context = MakeContext();
    const pqct::Hash256 context_digest = pqct::ComputePqctContextDigest(context);

    const std::string first = "proof-one";
    const std::string second = "proof-two";
    const pqct::Hash256 proof_hash_a = pqct::ComputePqctProofHash(
        reinterpret_cast<const unsigned char*>(first.data()), first.size());
    const pqct::Hash256 proof_hash_b = pqct::ComputePqctProofHash(
        reinterpret_cast<const unsigned char*>(second.data()), second.size());
    BOOST_CHECK(proof_hash_a != proof_hash_b);

    const pqct::Hash256 sig_a0 = pqct::ComputePqctSignatureHash(context_digest, proof_hash_a, 0);
    const pqct::Hash256 sig_a1 = pqct::ComputePqctSignatureHash(context_digest, proof_hash_a, 1);
    const pqct::Hash256 sig_b0 = pqct::ComputePqctSignatureHash(context_digest, proof_hash_b, 0);
    BOOST_CHECK(sig_a0 != sig_a1);
    BOOST_CHECK(sig_a0 != sig_b0);
    BOOST_CHECK(pqct::ComputePqctSignatureHash(context_digest, proof_hash_a, 0) == sig_a0);
}

BOOST_AUTO_TEST_CASE(mldsa_signature_binds_context_proof_and_input)
{
    using pq::MLDSA65_PUBKEY_SIZE;
    using pq::MLDSA65_SIGNATURE_SIZE;

    const pqct::PqctTxContext context = MakeContext();
    const std::string proof_bytes = "prototype-pqct-proof";
    const pqct::Hash256 proof_hash = pqct::ComputePqctProofHash(
        reinterpret_cast<const unsigned char*>(proof_bytes.data()), proof_bytes.size());

    std::vector<unsigned char> public_key(MLDSA65_PUBKEY_SIZE);
    std::vector<unsigned char> secret_key(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(
                            public_key.data(), secret_key.data()),
                        0);

    std::vector<unsigned char> signature;
    BOOST_REQUIRE(pq::SignPqctInputSignature(
        Span<const unsigned char>{secret_key.data(), secret_key.size()},
        context, proof_hash, 0, signature));
    BOOST_REQUIRE_EQUAL(signature.size(), MLDSA65_SIGNATURE_SIZE);

    const Span<const unsigned char> public_span{public_key.data(), public_key.size()};
    const Span<const unsigned char> signature_span{signature.data(), signature.size()};
    BOOST_CHECK(pq::VerifyPqctInputSignature(public_span, signature_span, context, proof_hash, 0));
    BOOST_CHECK(!pq::VerifyPqctInputSignature(public_span, signature_span, context, proof_hash, 1));

    auto other_context = context;
    other_context.chain_id[0] ^= 0x01;
    BOOST_CHECK(!pq::VerifyPqctInputSignature(public_span, signature_span,
                                              other_context, proof_hash, 0));

    auto other_proof_hash = proof_hash;
    other_proof_hash[0] ^= 0x01;
    BOOST_CHECK(!pq::VerifyPqctInputSignature(public_span, signature_span,
                                              context, other_proof_hash, 0));

    auto bad_signature = signature;
    bad_signature[0] ^= 0x01;
    BOOST_CHECK(!pq::VerifyPqctInputSignature(
        public_span,
        Span<const unsigned char>{bad_signature.data(), bad_signature.size()},
        context, proof_hash, 0));
}

BOOST_AUTO_TEST_CASE(context_matches_statement)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;
    using pqct::PqctStatement;

    const pqct::PqctTxContext base = MakeContext();
    PqctStatement statement;
    statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(1), Goldilocks::FromU64(1)));
    for (const auto& output : base.outputs) {
        statement.outputs.push_back(output.commitment);
    }
    statement.fee = base.fee;
    BOOST_CHECK(pqct::PqctContextMatchesStatement(base, statement));

    {
        auto context = base;
        context.version = 3;
        BOOST_CHECK(!pqct::PqctContextMatchesStatement(context, statement));
    }
    {
        auto context = base;
        context.inputs.pop_back();
        BOOST_CHECK(!pqct::PqctContextMatchesStatement(context, statement));
    }
    {
        auto context = base;
        context.outputs.pop_back();
        BOOST_CHECK(!pqct::PqctContextMatchesStatement(context, statement));
    }
    {
        auto context = base;
        context.fee += 1;
        BOOST_CHECK(!pqct::PqctContextMatchesStatement(context, statement));
    }
    {
        auto changed_statement = statement;
        changed_statement.fee += 1;
        BOOST_CHECK(!pqct::PqctContextMatchesStatement(base, changed_statement));
    }
}

BOOST_AUTO_TEST_SUITE_END()
