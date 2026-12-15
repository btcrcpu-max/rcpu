// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/commitment.h>
#include <pqct/merkle.h>
#include <pqct/statement.h>
#include <pqct/tx_context.h>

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

    context.outputs.push_back(CommitAmount(Goldilocks::FromU64(100), Goldilocks::FromU64(11)));
    context.outputs.push_back(CommitAmount(Goldilocks::FromU64(50), Goldilocks::FromU64(12)));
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
        context.outputs[0] = pqct::CommitAmount(pqct::Goldilocks::FromU64(101),
                                                pqct::Goldilocks::FromU64(11));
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

BOOST_AUTO_TEST_CASE(context_matches_statement)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;
    using pqct::PqctStatement;

    const pqct::PqctTxContext base = MakeContext();
    PqctStatement statement;
    statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(1), Goldilocks::FromU64(1)));
    statement.outputs = base.outputs;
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
