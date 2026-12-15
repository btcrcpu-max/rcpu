// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>
#include <pqct/commitment.h>
#include <pqct/ctransaction_adapter.h>
#include <pqct/transaction.h>
#include <streams.h>

#include <boost/test/unit_test.hpp>

#include <vector>

BOOST_AUTO_TEST_SUITE(pqct_primitives_tests)

BOOST_AUTO_TEST_CASE(v4_wrapper_roundtrip_and_payload_parse)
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
    inner.inputs.push_back(input);
    pqct::PqctTxOutput output;
    output.commitment = CommitAmount(Goldilocks::FromU64(10), Goldilocks::FromU64(1));
    inner.outputs.push_back(output);
    const std::vector<unsigned char> payload = pqct::SerializePqctTransaction(inner);
    BOOST_REQUIRE(!payload.empty());

    CMutableTransaction tx;
    tx.nVersion = PQCT_VERSION;
    tx.nLockTime = inner.lock_time;
    tx.vchPqct = payload;

    DataStream stream;
    stream << TX_WITH_WITNESS(tx);
    CMutableTransaction parsed;
    stream >> TX_WITH_WITNESS(parsed);

    BOOST_CHECK_EQUAL(parsed.nVersion, PQCT_VERSION);
    BOOST_CHECK_EQUAL(parsed.nLockTime, inner.lock_time);
    BOOST_CHECK(parsed.vchPqct == payload);
    BOOST_CHECK(parsed.vin.empty());
    BOOST_CHECK(parsed.vout.empty());

    const CTransaction immutable(tx);
    BOOST_CHECK(immutable.vchPqct == payload);
    BOOST_CHECK(!immutable.IsNull());

    TxValidationState state;
    BOOST_CHECK(!CheckTransaction(immutable, state));
    BOOST_CHECK(!state.IsValid());

    pqct::PqctTransaction decoded;
    BOOST_REQUIRE(pqct::DeserializePqctTransaction(
        parsed.vchPqct.data(), parsed.vchPqct.size(), decoded));
    BOOST_CHECK_EQUAL(decoded.version, inner.version);
    BOOST_CHECK_EQUAL(decoded.lock_time, inner.lock_time);
    BOOST_CHECK_EQUAL(decoded.fee, inner.fee);
    BOOST_REQUIRE_EQUAL(decoded.inputs.size(), 1U);
    BOOST_CHECK_EQUAL(decoded.inputs[0].outpoint.vout, 1U);
    BOOST_CHECK_EQUAL(decoded.inputs[0].sequence, 123U);
    BOOST_REQUIRE_EQUAL(decoded.outputs.size(), 1U);
    BOOST_CHECK(decoded.outputs[0].commitment == output.commitment);
}

BOOST_AUTO_TEST_CASE(v2_serialization_has_no_v4_payload)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = 9;
    tx.vin.emplace_back();
    tx.vout.emplace_back(CAmount{1000}, CScript());
    tx.vchPqct = {0x01, 0x02, 0x03};

    DataStream stream;
    stream << TX_WITH_WITNESS(tx);
    CMutableTransaction parsed;
    stream >> TX_WITH_WITNESS(parsed);

    BOOST_CHECK_EQUAL(parsed.nVersion, 2);
    BOOST_CHECK_EQUAL(parsed.nLockTime, 9);
    BOOST_CHECK_EQUAL(parsed.vin.size(), 1U);
    BOOST_CHECK_EQUAL(parsed.vout.size(), 1U);
    BOOST_CHECK(parsed.vchPqct.empty());
}

BOOST_AUTO_TEST_CASE(v4_adapter_wrap_and_parse)
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    pqct::PqctTransaction inner;
    inner.version = pqct::PQCT_TX_VERSION;
    inner.lock_time = 42;
    inner.fee = 7;
    pqct::PqctTxInput input;
    input.outpoint.vout = 1;
    inner.inputs.push_back(input);
    pqct::PqctTxOutput output;
    output.commitment = CommitAmount(Goldilocks::FromU64(10), Goldilocks::FromU64(1));
    inner.outputs.push_back(output);

    std::string error;
    CMutableTransaction wrapped;
    BOOST_REQUIRE(pqct::WrapPqctTransaction(inner, wrapped, &error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK_EQUAL(wrapped.nVersion, PQCT_VERSION);
    BOOST_CHECK_EQUAL(wrapped.nLockTime, inner.lock_time);
    BOOST_CHECK(!wrapped.vchPqct.empty());
    BOOST_CHECK(wrapped.vin.empty());
    BOOST_CHECK(wrapped.vout.empty());

    const CTransaction immutable(wrapped);
    pqct::PqctTransaction parsed;
    BOOST_REQUIRE(pqct::ParsePqctCTransaction(immutable, parsed, &error));
    BOOST_CHECK_EQUAL(parsed.version, inner.version);
    BOOST_CHECK_EQUAL(parsed.lock_time, inner.lock_time);
    BOOST_CHECK_EQUAL(parsed.fee, inner.fee);
    BOOST_REQUIRE_EQUAL(parsed.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(parsed.outputs.size(), 1U);

    pqct::PqctTransaction invalid_inner;
    CMutableTransaction rejected;
    BOOST_CHECK(!pqct::WrapPqctTransaction(invalid_inner, rejected, &error));
    BOOST_CHECK(!error.empty());

    auto bad_locktime = wrapped;
    bad_locktime.nLockTime += 1;
    const CTransaction bad_locktime_tx(bad_locktime);
    BOOST_CHECK(!pqct::ParsePqctCTransaction(bad_locktime_tx, parsed, &error));

    auto bad_payload = wrapped;
    bad_payload.vchPqct[0] ^= 0x01;
    const CTransaction bad_payload_tx(bad_payload);
    BOOST_CHECK(!pqct::ParsePqctCTransaction(bad_payload_tx, parsed, &error));

    auto legacy_fields = wrapped;
    legacy_fields.vin.emplace_back();
    const CTransaction legacy_fields_tx(legacy_fields);
    BOOST_CHECK(!pqct::ParsePqctCTransaction(legacy_fields_tx, parsed, &error));

    const CTransaction wrapped_tx(wrapped);
    BOOST_CHECK(!pqct::ValidatePqctCTransaction(
        wrapped_tx, pqct::Hash256{}, {}, &error));
}

BOOST_AUTO_TEST_SUITE_END()
