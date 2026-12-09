// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <blind.h>
#include <confidential_validation.h>
#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>

#include <vector>

BOOST_FIXTURE_TEST_SUITE(confidential_validation_tests, BasicTestingSetup)

// An all-explicit, fully balanced transaction validates and reports a zero fee.
BOOST_AUTO_TEST_CASE(explicit_balance_zero_fee)
{
    const CAmount amount = 500000;

    CTxOut input;
    input.nValue = amount;
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = 1;
    // Use a non-null prevout so this is not treated as a coinbase.
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x1111"), 0), CScript(), 0xffffffff));
    CTxOut out;
    out.nValue = amount;
    out.scriptPubKey = CScript() << OP_TRUE;
    mtx.vout.push_back(out);

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};

    CAmount fee = -1;
    BOOST_CHECK(VerifyAmounts(inputs, tx, fee));
    BOOST_CHECK_EQUAL(fee, CAmount(0));
}

// An explicit transaction whose outputs exceed its inputs is inflationary and
// must be rejected by the commitment balance check.
BOOST_AUTO_TEST_CASE(explicit_inflation_rejected)
{
    CTxOut input;
    input.nValue = 1000;
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = 1;
    // Non-null prevout keeps this from being classified as a coinbase.
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x2222"), 0), CScript(), 0xffffffff));
    CTxOut out;
    out.nValue = 1001; // more than the input
    out.scriptPubKey = CScript() << OP_TRUE;
    mtx.vout.push_back(out);

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};

    CAmount fee = -1;
    BOOST_CHECK(!VerifyAmounts(inputs, tx, fee));
}

// A v3 transaction carrying a committed (confidential) output with an empty
// range proof must be rejected: every confidential output needs a valid proof
// bounding its value to [0, 2^64), otherwise a miner could inflate supply.
BOOST_AUTO_TEST_CASE(committed_output_empty_rangeproof_rejected)
{
    CTxOut input;
    input.nValue = 1000 * COIN;
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = CT_VERSION;
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x3333"), 0), CScript(), 0xffffffff));

    // Build a structurally valid confidential output: a real Pedersen
    // commitment (so commitment parse succeeds) but with the range proof
    // stripped. The rejection must come from the range-proof check itself,
    // not from an unparsable commitment.
    CTxOut conf;
    uint256 blind, nonce;
    BOOST_REQUIRE(BlindOutput(conf.nValue, conf.nNonce, conf.vchRangeproof, blind, nonce, 1));
    conf.vchRangeproof.clear(); // no range proof
    conf.scriptPubKey = CScript() << OP_TRUE;
    mtx.vout.push_back(conf);

    CTxOut fee;
    fee.nValue.SetToAmount(1); // explicit fee output is required for CT txs
    fee.scriptPubKey.clear();  // IsFee(): explicit + empty script
    mtx.vout.push_back(fee);

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};

    CAmount txfee = 0;
    BOOST_CHECK(!VerifyAmounts(inputs, tx, txfee));
}

// A committed output whose range proof is garbage must also be rejected:
// same valid commitment, meaningless proof bytes instead.
BOOST_AUTO_TEST_CASE(committed_output_bad_rangeproof_rejected)
{
    CTxOut input;
    input.nValue = 1000 * COIN;
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = CT_VERSION;
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x4444"), 0), CScript(), 0xffffffff));

    CTxOut conf;
    uint256 blind, nonce;
    BOOST_REQUIRE(BlindOutput(conf.nValue, conf.nNonce, conf.vchRangeproof, blind, nonce, 1));
    conf.vchRangeproof.assign({0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03}); // garbage proof
    conf.scriptPubKey = CScript() << OP_TRUE;
    mtx.vout.push_back(conf);

    CTxOut fee;
    fee.nValue.SetToAmount(1);
    fee.scriptPubKey.clear();
    mtx.vout.push_back(fee);

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};

    CAmount txfee = 0;
    BOOST_CHECK(!VerifyAmounts(inputs, tx, txfee));
}

BOOST_AUTO_TEST_CASE(explicit_zero_output_is_identity)
{
    CTxOut input;
    input.nValue = 1000;
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = CT_VERSION;
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x5555"), 0), CScript(), 0xffffffff));
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    mtx.vout.emplace_back(0, CScript() << OP_RETURN); // e.g. a 0-value data output

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};

    CAmount txfee = -1;
    BOOST_CHECK(VerifyAmounts(inputs, tx, txfee, /*allow_zero_explicit=*/true));
    BOOST_CHECK_EQUAL(txfee, CAmount(0));
}

BOOST_AUTO_TEST_CASE(explicit_zero_input_and_output_are_identity)
{
    CTxOut input;
    input.nValue = 0;
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = CT_VERSION;
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x6666"), 0), CScript(), 0xffffffff));
    mtx.vout.emplace_back(0, CScript() << OP_TRUE);

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};

    CAmount txfee = -1;
    BOOST_CHECK(VerifyAmounts(inputs, tx, txfee, /*allow_zero_explicit=*/true));
    BOOST_CHECK_EQUAL(txfee, CAmount(0));
}

BOOST_AUTO_TEST_CASE(zero_fee_output_still_rejected)
{
    CTxOut input;
    input.nValue = 1000;
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = CT_VERSION;
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x7777"), 0), CScript(), 0xffffffff));
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    mtx.vout.emplace_back(0, CScript()); // fee-shaped and zero

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};

    CAmount txfee = -1;
    BOOST_CHECK(!VerifyAmounts(inputs, tx, txfee, /*allow_zero_explicit=*/true));
}

BOOST_AUTO_TEST_CASE(commitment_input_balanced_with_fee)
{
    constexpr CAmount input_amount{100000};
    constexpr CAmount fee_amount{30000};

    CTxOut input;
    uint256 blind_in;
    uint256 nonce_in;
    BOOST_REQUIRE(BlindOutput(input.nValue, input.nNonce, input.vchRangeproof, blind_in, nonce_in, input_amount));
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = CT_VERSION;
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x8888"), 0), CScript(), 0xffffffff));

    // The wallet-style path: blind the spendable output and leave the fee
    // output explicit. The input blind must balance the output commitment.
    CTxOut spend_out;
    spend_out.nValue.SetToAmount(input_amount - fee_amount);
    spend_out.scriptPubKey = CScript() << OP_TRUE;
    mtx.vout.push_back(spend_out);
    CTxOut fee_out;
    fee_out.nValue.SetToAmount(fee_amount);
    fee_out.scriptPubKey = CScript();
    mtx.vout.push_back(fee_out);

    std::vector<uint256> input_blinds{blind_in};
    std::vector<uint256> output_blinds;
    std::vector<uint256> output_nonces;
    BOOST_REQUIRE(BlindTransaction(input_blinds, mtx, output_blinds, output_nonces));

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};
    CAmount txfee = -1;
    BOOST_CHECK(VerifyAmounts(inputs, tx, txfee));
    BOOST_CHECK_EQUAL(txfee, fee_amount);
}

BOOST_AUTO_TEST_CASE(fee_accumulation_overflow)
{
    CTxOut input;
    input.nValue = MAX_MONEY;
    input.scriptPubKey = CScript() << OP_TRUE;

    CMutableTransaction mtx;
    mtx.nVersion = 1;
    mtx.vin.emplace_back(CTxIn(COutPoint(TxidFromString("0x2222"), 0), CScript(), 0xffffffff));
    mtx.vout.emplace_back(CTxOut(MAX_MONEY, CScript()));
    mtx.vout.emplace_back(CTxOut(MAX_MONEY, CScript()));

    const CTransaction tx(mtx);
    const std::vector<CTxOut> inputs{input};
    CAmount fee = -1;
    BOOST_CHECK(!VerifyAmounts(inputs, tx, fee));
}

BOOST_AUTO_TEST_SUITE_END()