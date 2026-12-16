// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <primitives/transaction.h>
#include <pqct/commitment.h>
#include <pqct/ctransaction_adapter.h>
#include <pqct/transaction.h>
#include <streams.h>

#include <boost/test/unit_test.hpp>

#include <vector>

namespace {

pqct::PqctTransaction MakeTransaction()
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    pqct::PqctTransaction inner;
    inner.version = pqct::PQCT_TX_VERSION;
    inner.lock_time = 42;
    inner.fee = 7;
    pqct::PqctTxInput input;
    input.outpoint.vout = 1;
    input.sequence = 123;
    input.signature.assign(3309, 0x11);
    input.public_key.assign(1952, 0x22);
    inner.inputs.push_back(input);
    pqct::PqctTxOutput output;
    output.commitment = CommitAmount(Goldilocks::FromU64(10), Goldilocks::FromU64(1));
    output.script_pubkey = {0x50, 0x51, 0x52, 0x53};
    output.note.assign(1133, 0x33);
    inner.outputs.push_back(output);
    inner.proof.assign(64, 0x44);
    return inner;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_primitives_tests)

BOOST_AUTO_TEST_CASE(pqct_confidential_value_prefix)
{
    unsigned char payload[32] = {};
    for (size_t i = 0; i < sizeof(payload); ++i) {
        payload[i] = static_cast<unsigned char>(i + 1);
    }
    CConfidentialValue value;
    BOOST_REQUIRE(value.SetToPqctCommitment(payload, sizeof(payload)));
    BOOST_CHECK(value.IsPqctCommitment());
    BOOST_CHECK(!value.IsCommitment());
    BOOST_CHECK(value.IsValid());

    DataStream stream;
    stream << value;
    CConfidentialValue decoded;
    stream >> decoded;
    BOOST_CHECK(decoded.IsPqctCommitment());
    unsigned char roundtrip[32] = {};
    BOOST_REQUIRE(decoded.GetPqctCommitment(roundtrip));
    BOOST_CHECK_EQUAL_COLLECTIONS(roundtrip, roundtrip + sizeof(roundtrip),
                                  payload, payload + sizeof(payload));

    CConfidentialValue explicit_value(CAmount{5});
    BOOST_CHECK(explicit_value.IsExplicit());
    BOOST_CHECK(explicit_value.IsValid());
    BOOST_CHECK(!explicit_value.IsPqctCommitment());
}

BOOST_AUTO_TEST_CASE(v4_ctransaction_roundtrip)
{
    const pqct::PqctTransaction inner = MakeTransaction();
    CMutableTransaction tx;
    std::string error;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(inner, tx, &error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK_EQUAL(tx.nVersion, PQCT_VERSION);
    BOOST_CHECK_EQUAL(tx.nLockTime, inner.lock_time);
    BOOST_CHECK_EQUAL(tx.nPqctFee, static_cast<CAmount>(inner.fee));
    BOOST_CHECK(tx.vchPqctProof == inner.proof);
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.vin[0].nValue.IsNull());
    BOOST_CHECK(tx.vout[0].nValue.IsPqctCommitment());
    BOOST_CHECK(tx.vout[0].nNonce.IsNull());
    BOOST_CHECK(tx.vout[0].vchRangeproof == inner.outputs[0].note);
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 2U);
    BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness.stack[0].size(), 3309U);
    BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness.stack[1].size(), 1952U);

    DataStream stream;
    stream << TX_WITH_WITNESS(tx);
    CMutableTransaction parsed;
    stream >> TX_WITH_WITNESS(parsed);
    BOOST_CHECK_EQUAL(parsed.nVersion, PQCT_VERSION);
    BOOST_CHECK_EQUAL(parsed.nLockTime, inner.lock_time);
    BOOST_CHECK_EQUAL(parsed.nPqctFee, static_cast<CAmount>(inner.fee));
    BOOST_CHECK(parsed.vchPqctProof == inner.proof);
    BOOST_CHECK_EQUAL(parsed.vin.size(), 1U);
    BOOST_CHECK_EQUAL(parsed.vout.size(), 1U);
    BOOST_CHECK(parsed.vout[0].nValue.IsPqctCommitment());
    BOOST_CHECK(parsed.vout[0].vchRangeproof == inner.outputs[0].note);

    const CTransaction immutable(parsed);
    BOOST_CHECK(!immutable.IsNull());
    BOOST_CHECK_EQUAL(immutable.GetFeeOut(), static_cast<CAmount>(inner.fee));

    pqct::PqctTransaction decoded;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(immutable, decoded, &error));
    BOOST_CHECK_EQUAL(decoded.version, inner.version);
    BOOST_CHECK_EQUAL(decoded.lock_time, inner.lock_time);
    BOOST_CHECK_EQUAL(decoded.fee, inner.fee);
    BOOST_REQUIRE_EQUAL(decoded.inputs.size(), 1U);
    BOOST_CHECK_EQUAL(decoded.inputs[0].outpoint.vout, 1U);
    BOOST_CHECK_EQUAL(decoded.inputs[0].sequence, 123U);
    BOOST_CHECK_EQUAL(decoded.inputs[0].signature.size(), 3309U);
    BOOST_CHECK_EQUAL(decoded.inputs[0].public_key.size(), 1952U);
    BOOST_REQUIRE_EQUAL(decoded.outputs.size(), 1U);
    BOOST_CHECK(decoded.outputs[0].commitment == inner.outputs[0].commitment);
    BOOST_CHECK(decoded.outputs[0].note == inner.outputs[0].note);
    BOOST_CHECK(decoded.proof == inner.proof);
}

BOOST_AUTO_TEST_CASE(v2_serialization_has_no_pqct_fields)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = 9;
    tx.vin.emplace_back();
    tx.vout.emplace_back(CAmount{1000}, CScript());
    tx.nPqctFee = 123;
    tx.vchPqctProof = {0x01, 0x02, 0x03};

    DataStream stream;
    stream << TX_WITH_WITNESS(tx);
    CMutableTransaction parsed;
    stream >> TX_WITH_WITNESS(parsed);

    BOOST_CHECK_EQUAL(parsed.nVersion, 2);
    BOOST_CHECK_EQUAL(parsed.nLockTime, 9);
    BOOST_CHECK_EQUAL(parsed.vin.size(), 1U);
    BOOST_CHECK_EQUAL(parsed.vout.size(), 1U);
    BOOST_CHECK_EQUAL(parsed.nPqctFee, 0);
    BOOST_CHECK(parsed.vchPqctProof.empty());
}

BOOST_AUTO_TEST_CASE(v4_conversion_rejects_invalid_fields)
{
    const pqct::PqctTransaction inner = MakeTransaction();
    CMutableTransaction tx;
    std::string error;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(inner, tx, &error));

    auto bad_value = tx;
    bad_value.vout[0].nValue.SetToAmount(5);
    const CTransaction bad_value_tx(bad_value);
    pqct::PqctTransaction decoded;
    BOOST_CHECK(!pqct::ConvertPqctTransaction(bad_value_tx, decoded, &error));

    auto bad_input_value = tx;
    bad_input_value.vin[0].nValue.SetToAmount(1);
    const CTransaction bad_input_value_tx(bad_input_value);
    BOOST_CHECK(!pqct::ConvertPqctTransaction(bad_input_value_tx, decoded, &error));

    auto bad_witness = tx;
    bad_witness.vin[0].scriptWitness.stack.resize(1);
    const CTransaction bad_witness_tx(bad_witness);
    BOOST_CHECK(!pqct::ConvertPqctTransaction(bad_witness_tx, decoded, &error));

    auto legacy = tx;
    legacy.nVersion = 2;
    const CTransaction legacy_tx(legacy);
    BOOST_CHECK(!pqct::ConvertPqctTransaction(legacy_tx, decoded, &error));

    pqct::PqctTransaction invalid_inner;
    CMutableTransaction rejected;
    BOOST_CHECK(!pqct::ConvertPqctTransaction(invalid_inner, rejected, &error));
    BOOST_CHECK(!error.empty());
}

BOOST_AUTO_TEST_SUITE_END()
