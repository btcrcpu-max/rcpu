// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <blind.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <confidential_validation.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <util/transaction_identifier.h>

#include <limits>
#include <map>
#include <vector>

// Minimal in-memory CCoinsView used to feed CheckTxInputs with a
// hand-built UTXO set (one or two coins per test).
class CCoinsViewTest : public CCoinsView
{
    std::map<COutPoint, Coin> m_coins;

public:
    void Add(const COutPoint& outpoint, Coin coin)
    {
        m_coins.emplace(outpoint, std::move(coin));
    }

    bool GetCoin(const COutPoint& outpoint, Coin& coin) const override
    {
        auto it = m_coins.find(outpoint);
        if (it == m_coins.end()) {
            return false;
        }
        coin = it->second;
        return true;
    }

    uint256 GetBestBlock() const override { return uint256{}; }

    bool BatchWrite(CCoinsMap& mapCoins, const uint256& hashBlock, bool erase) override
    {
        for (auto& [outpoint, entry] : mapCoins) {
            if (entry.flags & CCoinsCacheEntry::DIRTY) {
                m_coins[outpoint] = entry.coin;
            }
        }
        return true;
    }
};

namespace {
/** Build a coin with an explicit (non-CT) output of the given amount. */
Coin MakeExplicitCoin(const CAmount amount, int nHeight = 100)
{
    CTxOut out;
    out.nValue.SetToAmount(amount);
    out.scriptPubKey = CScript() << OP_TRUE;
    return Coin(std::move(out), nHeight, /*fCoinBase=*/false);
}

/** Build a coin with a real Pedersen commitment (blinded) output. */
Coin MakeCommitmentCoin(const CAmount amount, int nHeight = 100)
{
    CTxOut out;
    uint256 blind, nonce;
    BOOST_REQUIRE(BlindOutput(out.nValue, out.nNonce, out.vchRangeproof, blind, nonce, amount));
    out.scriptPubKey = CScript() << OP_TRUE;
    return Coin(std::move(out), nHeight, /*fCoinBase=*/false);
}

/** A v1/v2 (non-CT) transaction spending the given outpoints to a single explicit output. */
CMutableTransaction MakeLegacySpend(const std::vector<COutPoint>& prevouts, const CAmount value_out)
{
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    for (const COutPoint& prevout : prevouts) {
        mtx.vin.emplace_back(CTxIn(prevout, CScript(), 0xffffffff));
    }
    CTxOut out;
    out.nValue.SetToAmount(value_out);
    out.scriptPubKey = CScript() << OP_TRUE;
    mtx.vout.push_back(out);
    return mtx;
}

class CTModeGuard
{
    const bool m_old;

public:
    explicit CTModeGuard(bool enabled) : m_old{g_con_elementsmode}
    {
        g_con_elementsmode = enabled;
    }
    ~CTModeGuard() { g_con_elementsmode = m_old; }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(tx_verify_tests, BasicTestingSetup)

// A legacy (v2) transaction spending an explicit output is untouched by the
// B2 rule and validates with the expected fee.
BOOST_AUTO_TEST_CASE(v2_spends_explicit_ok)
{
    const COutPoint prevout{TxidFromString("0x1111"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};
    const CMutableTransaction mtx = MakeLegacySpend({prevout}, 1000 * COIN);
    const CTransaction tx{mtx};

    TxValidationState state;
    CAmount txfee = -1;
    BOOST_CHECK(Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/200, txfee));
    BOOST_CHECK(state.IsValid());
    BOOST_CHECK_EQUAL(txfee, 0);
}

// B2 core rule: a legacy (v2) transaction must not spend a confidential
// (committed) output, even if the commitment would parse as "zero" amount.
BOOST_AUTO_TEST_CASE(v2_spends_commitment_rejected)
{
    const COutPoint prevout{TxidFromString("0x2222"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeCommitmentCoin(1000 * COIN));

    CCoinsViewCache view{&base};
    const CMutableTransaction mtx = MakeLegacySpend({prevout}, 1000 * COIN);
    const CTransaction tx{mtx};

    TxValidationState state;
    CAmount txfee = -1;
    BOOST_CHECK(!Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/200, txfee));
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-v2-spend-ct");
    BOOST_CHECK_EQUAL(state.GetDebugMessage(), "non-CT transaction spends a confidential output");
}

// The B2 rule fires as soon as *any* input of a legacy transaction is a
// commitment; a mixed explicit + committed input set is also rejected.
BOOST_AUTO_TEST_CASE(v2_mixed_inputs_commitment_rejected)
{
    const COutPoint prev_explicit{TxidFromString("0x3333"), 0};
    const COutPoint prev_committed{TxidFromString("0x4444"), 0};

    CCoinsViewTest base;
    base.Add(prev_explicit, MakeExplicitCoin(1000 * COIN));
    base.Add(prev_committed, MakeCommitmentCoin(1000 * COIN));

    CCoinsViewCache view{&base};
    const CMutableTransaction mtx = MakeLegacySpend({prev_explicit, prev_committed}, 2000 * COIN);
    const CTransaction tx{mtx};

    TxValidationState state;
    CAmount txfee = -1;
    BOOST_CHECK(!Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/200, txfee));
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-v2-spend-ct");
}

// The B2 rule is scoped to legacy transactions only: a v3 (CT) transaction
// spending a committed output must NOT be rejected with the B2 reason. The
// CT path decides on its own (balance / mode checks), independent of B2.
BOOST_AUTO_TEST_CASE(v3_commitment_spend_not_governed_by_b2)
{
    const COutPoint prevout{TxidFromString("0x5555"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeCommitmentCoin(1000 * COIN));

    CCoinsViewCache view{&base};
    CMutableTransaction mtx = MakeLegacySpend({prevout}, 1000 * COIN);
    mtx.nVersion = CT_VERSION;
    const CTransaction tx{mtx};

    TxValidationState state;
    CAmount txfee = -1;
    // Whatever the CT path decides (in the default test env it reaches the
    // -ctmode gate), it must not be the B2 legacy-only reject reason.
    if (!Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/200, txfee)) {
        BOOST_CHECK_NE(state.GetRejectReason(), "bad-txns-v2-spend-ct");
    } else {
        // A valid CT spend may also be accepted; either way B2 must stay out.
        BOOST_CHECK(state.IsValid());
    }
}

// A2: range proof at exactly the max size (5134) must NOT be rejected as
// "too-large".  It may still fail later (balance / verification), but the
// size gate must let it through.
BOOST_AUTO_TEST_CASE(rangeproof_exactly_max_ok)
{
    const COutPoint prevout{TxidFromString("0x6666"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};
    CMutableTransaction mtx = MakeLegacySpend({prevout}, 1000 * COIN);
    mtx.nVersion = CT_VERSION;
    mtx.vout[0].vchRangeproof.assign(MAX_RANGEPROOF_SIZE, 0x00);

    const CTransaction tx{mtx};
    TxValidationState state;
    CAmount txfee = -1;

    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;
    if (!Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/200, txfee)) {
        BOOST_CHECK_NE(state.GetRejectReason(), "bad-txns-rangeproof-too-large");
    }
    g_con_elementsmode = old_ct_mode;
}

// A2: range proof one byte over the max is rejected immediately before
// any balance verification.
BOOST_AUTO_TEST_CASE(rangeproof_over_max_rejected)
{
    const COutPoint prevout{TxidFromString("0x7777"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};
    CMutableTransaction mtx = MakeLegacySpend({prevout}, 1000 * COIN);
    mtx.nVersion = CT_VERSION;
    mtx.vout[0].vchRangeproof.assign(MAX_RANGEPROOF_SIZE + 1, 0x00);

    const CTransaction tx{mtx};
    TxValidationState state;
    CAmount txfee = -1;

    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;
    BOOST_CHECK(!Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/200, txfee));
    g_con_elementsmode = old_ct_mode;

    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-rangeproof-too-large");
    BOOST_CHECK(state.GetDebugMessage().find("rangeproof too large") != std::string::npos);
    BOOST_CHECK(state.GetDebugMessage().find("5135") != std::string::npos);
}

// RCPU hardening (C-1): an undefined transaction version (v4+) deserializes
// with the CT wire format (nVersion == CT_VERSION) but is only validated for
// nVersion == CT_VERSION. Without the version whitelist it would fall through
// to the legacy accounting, ignoring commitment outputs: a v4 tx carrying a
// 500 RCPU commitment would effectively spend it from nothing (unlimited
// mint). Both the consensus entry CheckTransaction and the defense-in-depth
// CheckTxInputs must reject it.
BOOST_AUTO_TEST_CASE(v4_mint_rejected)
{
    const COutPoint prevout{TxidFromString("0x8888"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};

    // v4: 1 explicit input -> 1 explicit output + 1 commitment output.
    CMutableTransaction mtx = MakeLegacySpend({prevout}, 500 * COIN);
    mtx.nVersion = CT_VERSION + 1;
    CTxOut comm_out;
    uint256 blind, nonce;
    BOOST_REQUIRE(BlindOutput(comm_out.nValue, comm_out.nNonce, comm_out.vchRangeproof, blind, nonce, 500 * COIN));
    comm_out.scriptPubKey = CScript() << OP_TRUE;
    mtx.vout.push_back(std::move(comm_out));

    const CTransaction tx{mtx};

    // Consensus entry point: `bad-txns-version`.
    TxValidationState state_tx;
    BOOST_CHECK(!CheckTransaction(tx, state_tx));
    BOOST_CHECK(state_tx.IsInvalid());
    BOOST_CHECK_EQUAL(state_tx.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state_tx.GetRejectReason(), "bad-txns-version");

    // Defense in depth: CheckTxInputs also rejects the undefined version.
    TxValidationState state_inputs;
    CAmount txfee = -1;
    BOOST_CHECK(!Consensus::CheckTxInputs(tx, state_inputs, view, /*nSpendHeight=*/200, txfee));
    BOOST_CHECK(state_inputs.IsInvalid());
    BOOST_CHECK_EQUAL(state_inputs.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state_inputs.GetRejectReason(), "bad-txns-version");
}

// RCPU hardening (C-1): a legacy (non-CT) transaction carrying a commitment
// output must be rejected at the consensus entry point. Even if the version
// whitelist were ever loosened, this guarantees a non-CT tx can never smuggle
// a commitment into the UTXO set.
BOOST_AUTO_TEST_CASE(nonct_commitment_output_rejected)
{
    const COutPoint prevout{TxidFromString("0x9999"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};

    // v2 with an explicit output + a commitment output.
    CMutableTransaction mtx = MakeLegacySpend({prevout}, 500 * COIN);
    CTxOut comm_out;
    uint256 blind, nonce;
    BOOST_REQUIRE(BlindOutput(comm_out.nValue, comm_out.nNonce, comm_out.vchRangeproof, blind, nonce, 500 * COIN));
    comm_out.scriptPubKey = CScript() << OP_TRUE;
    mtx.vout.push_back(std::move(comm_out));
    BOOST_CHECK_EQUAL(mtx.nVersion, 2);

    const CTransaction tx{mtx};

    TxValidationState state;
    BOOST_CHECK(!CheckTransaction(tx, state));
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-nonct-commitment");

    // Defense in depth: CheckTxInputs rejects it too (B2 input rule fires on
    // the explicit input, but the version whitelist already ran, so this must
    // still be a consensus rejection, not a crash on GetAmount()).
    TxValidationState state_inputs;
    CAmount txfee = -1;
    BOOST_CHECK(!Consensus::CheckTxInputs(tx, state_inputs, view, /*nSpendHeight=*/200, txfee));
    BOOST_CHECK(state_inputs.IsInvalid());
}

// Regression: the C-1 hardening must not disturb legal v3 CT transactions.
// A v3 tx spending an explicit input to an explicit output plus an explicit
// fee output still passes VerifyAmounts (tally balance).
BOOST_AUTO_TEST_CASE(v3_explicit_spend_passes_verifyamounts)
{
    const COutPoint prevout{TxidFromString("0xaaaa"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};
    CMutableTransaction mtx = MakeLegacySpend({prevout}, 600 * COIN);
    mtx.nVersion = CT_VERSION;
    // Second output: fee-only output (explicit value, empty scriptPubKey).
    CTxOut fee_out;
    fee_out.nValue.SetToAmount(400 * COIN);
    mtx.vout.push_back(std::move(fee_out));

    const CTransaction tx{mtx};
    TxValidationState state;
    CAmount txfee = -1;

    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;
    BOOST_CHECK(Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/200, txfee));
    g_con_elementsmode = old_ct_mode;

    BOOST_CHECK(state.IsValid());
    BOOST_CHECK_EQUAL(txfee, 400 * COIN);
}

// RCPU hardening (M-2): CTxIn::nValue is serialized for v3 transactions, but no
// consensus rule reads it and no signature hash covers it (legacy
// SerializeInput, BIP143 and BIP341 all omit it). A third party can therefore
// rewrite it without invalidating any signature, changing the txid (non-witness
// malleability). The wallet never sets the field, and a full-chain scan of
// mainnet (blocks 0..20364) found no non-null value, so requiring null is a
// tightening rule that cannot invalidate a historical block.
BOOST_AUTO_TEST_CASE(ct_input_value_must_be_null)
{
    const COutPoint prevout{TxidFromString("0xbbbb"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};

    // Legal shape: v3, null input nValue, explicit output + explicit fee output.
    CMutableTransaction mtx = MakeLegacySpend({prevout}, 600 * COIN);
    mtx.nVersion = CT_VERSION;
    CTxOut fee_out;
    fee_out.nValue.SetToAmount(400 * COIN);
    mtx.vout.push_back(std::move(fee_out));

    BOOST_REQUIRE(mtx.vin.at(0).nValue.IsNull());

    TxValidationState state_ok;
    BOOST_CHECK(CheckTransaction(CTransaction{mtx}, state_ok));
    BOOST_CHECK(state_ok.IsValid());

    // Any non-null encoding must be rejected at both consensus entry points.
    mtx.vin[0].nValue.SetToAmount(1234 * COIN);
    const CTransaction tx{mtx};

    TxValidationState state_tx;
    BOOST_CHECK(!CheckTransaction(tx, state_tx));
    BOOST_CHECK(state_tx.IsInvalid());
    BOOST_CHECK_EQUAL(state_tx.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state_tx.GetRejectReason(), "bad-txns-ct-input-value");

    // Defense in depth: a caller that skipped CheckTransaction() must not be
    // able to relay it either.
    TxValidationState state_inputs;
    CAmount txfee = -1;
    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;
    BOOST_CHECK(!Consensus::CheckTxInputs(tx, state_inputs, view, /*nSpendHeight=*/200, txfee));
    g_con_elementsmode = old_ct_mode;

    BOOST_CHECK(state_inputs.IsInvalid());
    BOOST_CHECK_EQUAL(state_inputs.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state_inputs.GetRejectReason(), "bad-txns-ct-input-value");
}

// RCPU hardening (P1-2): from nBanPathAHeight onward the legacy path-A
// plaintext-nonce encoding (33-byte CConfidentialNonce with 0x02 prefix,
// leaking the rewind nonce on-chain) must be rejected at the consensus
// layer with `bad-ct-legacy-nonce`. Below the activation height the same
// output remains legal (soft-fork, does not burn existing UTXOs).
BOOST_AUTO_TEST_CASE(path_a_plaintext_nonce_banned_from_height)
{
    const COutPoint prevout{TxidFromString("0xcccc"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};

    // v3 CT tx: 1 explicit input -> 1 explicit output + 1 fee output.
    // The first output carries the legacy path-A nonce encoding.
    CMutableTransaction mtx = MakeLegacySpend({prevout}, 600 * COIN);
    mtx.nVersion = CT_VERSION;
    mtx.vout[0].nNonce.vchCommitment.assign(33, 0x00);
    mtx.vout[0].nNonce.vchCommitment[0] = 0x02;
    CTxOut fee_out;
    fee_out.nValue.SetToAmount(400 * COIN);
    mtx.vout.push_back(std::move(fee_out));

    const CTransaction tx{mtx};
    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;

    // Below activation height: legal.
    TxValidationState state_below;
    CAmount txfee = -1;
    BOOST_CHECK(Consensus::CheckTxInputs(tx, state_below, view, /*nSpendHeight=*/199, txfee,
        /*nCTActivationHeight=*/0, /*nBanPathAHeight=*/200));
    BOOST_CHECK(state_below.IsValid());

    // At/above activation height: rejected as bad-ct-legacy-nonce.
    TxValidationState state_banned;
    CAmount txfee2 = -1;
    BOOST_CHECK(!Consensus::CheckTxInputs(tx, state_banned, view, /*nSpendHeight=*/200, txfee2,
        /*nCTActivationHeight=*/0, /*nBanPathAHeight=*/200));
    BOOST_CHECK(state_banned.IsInvalid());
    BOOST_CHECK_EQUAL(state_banned.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(state_banned.GetRejectReason(), "bad-ct-legacy-nonce");

    g_con_elementsmode = old_ct_mode;
}

// RCPU hardening (P1-2): a legal path-B nonce (33-byte 0x03 prefix, ECDH
// ephemeral pubkey) must NOT be rejected even above nBanPathAHeight. Only
// the 0x02 plaintext-nonce prefix is banned.
BOOST_AUTO_TEST_CASE(path_b_nonce_allowed_after_height)
{
    const COutPoint prevout{TxidFromString("0xdddd"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));

    CCoinsViewCache view{&base};

    CMutableTransaction mtx = MakeLegacySpend({prevout}, 600 * COIN);
    mtx.nVersion = CT_VERSION;
    // Path B: 33-byte encoding with 0x03 prefix (odd Y pubkey).
    mtx.vout[0].nNonce.vchCommitment.assign(33, 0x00);
    mtx.vout[0].nNonce.vchCommitment[0] = 0x03;
    mtx.vout[0].nNonce.vchCommitment[1] = 0x01; // keep bytes non-trivial
    CTxOut fee_out;
    fee_out.nValue.SetToAmount(400 * COIN);
    mtx.vout.push_back(std::move(fee_out));

    const CTransaction tx{mtx};
    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;

    TxValidationState state;
    CAmount txfee = -1;
    BOOST_CHECK(Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/200, txfee,
        /*nCTActivationHeight=*/0, /*nBanPathAHeight=*/0));
    BOOST_CHECK(state.IsValid());
    BOOST_CHECK_NE(state.GetRejectReason(), "bad-ct-legacy-nonce");

    g_con_elementsmode = old_ct_mode;
}

// RCPU M-2 activation: an explicit zero output is rejected before
// nCTStrictRulesHeight (historical ExplicitCommit(0) behavior) and accepted
// as the Pedersen identity from that height onward.
BOOST_AUTO_TEST_CASE(explicit_zero_gated_by_strict_height)
{
    const COutPoint prevout{TxidFromString("0xeeee"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));
    CCoinsViewCache view{&base};

    CMutableTransaction mtx = MakeLegacySpend({prevout}, 1000 * COIN);
    mtx.nVersion = CT_VERSION;
    mtx.vout.emplace_back(0, CScript() << OP_RETURN);

    const CTransaction tx{mtx};
    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;

    TxValidationState before;
    CAmount fee_before = -1;
    BOOST_CHECK(!Consensus::CheckTxInputs(tx, before, view, /*nSpendHeight=*/199, fee_before,
        /*nCTActivationHeight=*/0, /*nBanPathAHeight=*/0, /*nCTStrictRulesHeight=*/200));
    BOOST_CHECK_EQUAL(before.GetRejectReason(), "bad-txns-ct-balance");

    TxValidationState at_height;
    CAmount fee_at = -1;
    BOOST_CHECK(Consensus::CheckTxInputs(tx, at_height, view, /*nSpendHeight=*/200, fee_at,
        /*nCTActivationHeight=*/0, /*nBanPathAHeight=*/0, /*nCTStrictRulesHeight=*/200));
    BOOST_CHECK(at_height.IsValid());
    BOOST_CHECK_EQUAL(fee_at, 0);

    g_con_elementsmode = old_ct_mode;
}

// RCPU M-1: from nCTStrictRulesHeight a confidential output must carry a
// non-null, on-curve nonce. CheckTxInputs is the shared enforcement point for
// both the mempool path (validation.cpp test-accept, spend height = tip + 1)
// and the block path (ConnectBlock), so covering it here covers both.
BOOST_AUTO_TEST_CASE(strict_nonce_rules_reject_null_and_bad_points)
{
    const COutPoint prevout{TxidFromString("0xffff"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeCommitmentCoin(1000 * COIN));
    CCoinsViewCache view{&base};

    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;

    const auto expect_reject = [&](const std::vector<unsigned char>& nonce, const char* reason) {
        CMutableTransaction mtx;
        mtx.nVersion = CT_VERSION;
        mtx.vin.emplace_back(CTxIn(prevout, CScript(), 0xffffffff));

        CTxOut out;
        uint256 blind, out_nonce;
        BOOST_REQUIRE(BlindOutput(out.nValue, out.nNonce, out.vchRangeproof, blind, out_nonce, 500 * COIN));
        out.scriptPubKey = CScript() << OP_TRUE;
        out.nNonce.vchCommitment = nonce;
        mtx.vout.push_back(out);

        CTxOut fee;
        fee.nValue.SetToAmount(500 * COIN);
        mtx.vout.push_back(fee);

        const CTransaction tx{mtx};
        TxValidationState state;
        CAmount fee_out = -1;
        BOOST_CHECK(!Consensus::CheckTxInputs(tx, state, view, /*nSpendHeight=*/300, fee_out,
            /*nCTActivationHeight=*/0, /*nBanPathAHeight=*/0, /*nCTStrictRulesHeight=*/200));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };

    // Null nonce: the recipient cannot rewind the output.
    expect_reject({}, "bad-ct-nonce-missing");

    // Legacy 0x02 (Path A plaintext nonce) prefix, even over a valid curve X.
    // X of the secp256k1 generator is a valid point, so only the prefix rule
    // can reject it.
    std::vector<unsigned char> legacy{0x02};
    legacy.insert(legacy.end(), {
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
        0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
        0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
        0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98});
    expect_reject(legacy, "bad-ct-nonce-point");

    // 0x03 prefix with an off-curve X (all 0xff exceeds the field prime).
    std::vector<unsigned char> off_curve{0x03};
    off_curve.insert(off_curve.end(), 32, 0xff);
    expect_reject(off_curve, "bad-ct-nonce-point");

    g_con_elementsmode = old_ct_mode;
}

// RCPU CT-01: the strict nonce rule must switch exactly at
// nCTStrictRulesHeight. Below it a null or off-curve nonce is only subject to
// the shape rule, so the strict reject reason must not appear; at H and H + 1 it
// must appear. This is the boundary the existing tests skipped.
BOOST_AUTO_TEST_CASE(strict_nonce_boundary_heights)
{
    const COutPoint prevout{TxidFromString("0xabab"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeCommitmentCoin(1000 * COIN));
    CCoinsViewCache view{&base};

    const CTModeGuard ct_guard{true};

    constexpr int nStrictHeight{200};
    const auto reject_reason = [&](int spend_height, const std::vector<unsigned char>& nonce) {
        CMutableTransaction mtx;
        mtx.nVersion = CT_VERSION;
        mtx.vin.emplace_back(CTxIn(prevout, CScript(), 0xffffffff));

        CTxOut out;
        uint256 blind, out_nonce;
        BOOST_REQUIRE(BlindOutput(out.nValue, out.nNonce, out.vchRangeproof, blind, out_nonce, 500 * COIN));
        out.scriptPubKey = CScript() << OP_TRUE;
        out.nNonce.vchCommitment = nonce;
        mtx.vout.push_back(out);

        CTxOut fee;
        fee.nValue.SetToAmount(500 * COIN);
        mtx.vout.push_back(fee);

        const CTransaction tx{mtx};
        TxValidationState state;
        CAmount fee_out = -1;
        static_cast<void>(Consensus::CheckTxInputs(tx, state, view, spend_height, fee_out,
            /*nCTActivationHeight=*/0, /*nBanPathAHeight=*/0, /*nCTStrictRulesHeight=*/nStrictHeight));
        return state.GetRejectReason();
    };

    // Null nonce: not a strict-rule violation below H, rejected at H and H + 1.
    BOOST_CHECK_NE(reject_reason(nStrictHeight - 1, {}), "bad-ct-nonce-missing");
    BOOST_CHECK_EQUAL(reject_reason(nStrictHeight, {}), "bad-ct-nonce-missing");
    BOOST_CHECK_EQUAL(reject_reason(nStrictHeight + 1, {}), "bad-ct-nonce-missing");

    // 0x03 prefix over an off-curve X: shape-valid, so only the strict rule can
    // reject it.
    std::vector<unsigned char> off_curve{0x03};
    off_curve.insert(off_curve.end(), 32, 0xff);
    BOOST_CHECK_NE(reject_reason(nStrictHeight - 1, off_curve), "bad-ct-nonce-point");
    BOOST_CHECK_EQUAL(reject_reason(nStrictHeight, off_curve), "bad-ct-nonce-point");
    BOOST_CHECK_EQUAL(reject_reason(nStrictHeight + 1, off_curve), "bad-ct-nonce-point");
}

// RCPU CT-01: the legacy shape rule switches exactly at nBanPathAHeight and only
// applies to outputs the strict rule does not own (explicit/fee outputs here).
BOOST_AUTO_TEST_CASE(legacy_nonce_shape_boundary_heights)
{
    const COutPoint prevout{TxidFromString("0xcdcd"), 0};

    CCoinsViewTest base;
    base.Add(prevout, MakeExplicitCoin(1000 * COIN));
    CCoinsViewCache view{&base};

    const CTModeGuard ct_guard{true};

    constexpr int nBanHeight{100};
    constexpr int nStrictHeight{200};
    const auto reject_reason = [&](int spend_height) {
        CMutableTransaction mtx;
        mtx.nVersion = CT_VERSION;
        mtx.vin.emplace_back(CTxIn(prevout, CScript(), 0xffffffff));

        // Explicit output carrying a non-null nonce with the legacy 0x02 prefix.
        CTxOut out;
        out.nValue.SetToAmount(1000 * COIN);
        out.scriptPubKey = CScript() << OP_TRUE;
        out.nNonce.vchCommitment.assign(33, 0x02);
        mtx.vout.push_back(out);

        const CTransaction tx{mtx};
        TxValidationState state;
        CAmount fee_out = -1;
        static_cast<void>(Consensus::CheckTxInputs(tx, state, view, spend_height, fee_out,
            /*nCTActivationHeight=*/0, /*nBanPathAHeight=*/nBanHeight, /*nCTStrictRulesHeight=*/nStrictHeight));
        return state.GetRejectReason();
    };

    BOOST_CHECK_NE(reject_reason(nBanHeight - 1), "bad-ct-legacy-nonce");
    BOOST_CHECK_EQUAL(reject_reason(nBanHeight), "bad-ct-legacy-nonce");
    BOOST_CHECK_EQUAL(reject_reason(nBanHeight + 1), "bad-ct-legacy-nonce");
}

// RCPU M-1 positive coverage: both valid nonce encodings (0x03 compressed
// ephemeral pubkey and 0x04 x-only key) must pass at/after the strict height.
BOOST_AUTO_TEST_CASE(strict_nonce_rules_accept_valid_points)
{
    const bool old_ct_mode = g_con_elementsmode;
    g_con_elementsmode = true;

    // BlindOutputToRecipient always emits a valid 0x03 ECDH nonce. Reusing
    // its X coordinate with the 0x04 Path C prefix gives the other valid
    // encoding; both must be accepted by the strict-nonce validator.
    CTxOut out;
    CKey recipient;
    recipient.MakeNewKey(true);
    uint256 blind;
    BOOST_REQUIRE(BlindOutputToRecipient(out.nValue, out.nNonce, out.vchRangeproof,
                                         blind, 500 * COIN, recipient.GetPubKey()));
    BOOST_REQUIRE_EQUAL(out.nNonce.vchCommitment.size(), 33U);
    BOOST_REQUIRE_EQUAL(out.nNonce.vchCommitment[0], 0x03);
    BOOST_CHECK(IsValidConfidentialNonce(out.nNonce));

    out.nNonce.vchCommitment[0] = 0x04;
    BOOST_CHECK(IsValidConfidentialNonce(out.nNonce));

    g_con_elementsmode = old_ct_mode;
}

BOOST_AUTO_TEST_CASE(pq_migration_framework)
{
    const auto max_height = std::numeric_limits<int>::max();

    // Old CT commitment spend is rejected at the CT sunset height.
    {
        const COutPoint prevout{TxidFromString("0x9001"), 0};
        CCoinsViewTest base;
        base.Add(prevout, MakeCommitmentCoin(1000, 100));
        CCoinsViewCache view{&base};

        CMutableTransaction mtx;
        mtx.nVersion = CT_VERSION;
        mtx.vin.emplace_back(prevout, CScript(), 0xffffffff);
        mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
        const CTransaction tx{mtx};

        TxValidationState state;
        CAmount fee = -1;
        BOOST_CHECK(!Consensus::CheckTxInputs(tx, state, view, 200, fee,
            0, max_height, max_height, /*nCTSunsetHeight=*/200, max_height, max_height));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-ct-sunset-spend");
    }

    // A new commitment output is rejected at the CT sunset height.
    {
        const COutPoint prevout{TxidFromString("0x9002"), 0};
        CCoinsViewTest base;
        base.Add(prevout, MakeExplicitCoin(1000, 100));
        CCoinsViewCache view{&base};

        CMutableTransaction mtx;
        mtx.nVersion = CT_VERSION;
        mtx.vin.emplace_back(prevout, CScript(), 0xffffffff);
        CTxOut committed;
        uint256 blind, nonce;
        BOOST_REQUIRE(BlindOutput(committed.nValue, committed.nNonce, committed.vchRangeproof, blind, nonce, 500));
        committed.scriptPubKey = CScript() << OP_TRUE;
        mtx.vout.push_back(committed);
        mtx.vout.emplace_back(500, CScript());
        const CTransaction tx{mtx};

        TxValidationState state;
        CAmount fee = -1;
        BOOST_CHECK(!Consensus::CheckTxInputs(tx, state, view, 200, fee,
            0, max_height, max_height, /*nCTSunsetHeight=*/200, max_height, max_height));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-ct-sunset-output");
    }

    // PQ P2WSH is allowed after the ECDSA sunset; legacy P2WSH is not.
    const auto make_p2wsh_coin = [](const CScript& witness_script, bool corrupt_hash) {
        uint256 hash;
        CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(hash.begin());
        if (corrupt_hash) hash.begin()[0] ^= 0x01;
        CTxOut out;
        out.nValue.SetToAmount(1000);
        out.scriptPubKey = CScript() << OP_0 << ToByteVector(hash);
        return Coin(std::move(out), 100, false);
    };
    const auto run_p2wsh = [&](const CScript& witness_script, bool corrupt_hash = false) {
        const COutPoint prevout{TxidFromString("0x9003"), 0};
        CCoinsViewTest base;
        base.Add(prevout, make_p2wsh_coin(witness_script, corrupt_hash));
        CCoinsViewCache view{&base};

        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.emplace_back(prevout, CScript(), 0xffffffff);
        mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
        mtx.vin[0].scriptWitness.stack.emplace_back(witness_script.begin(), witness_script.end());
        const CTransaction tx{mtx};

        TxValidationState state;
        CAmount fee = -1;
        const bool ok = Consensus::CheckTxInputs(tx, state, view, 200, fee,
            0, max_height, max_height, max_height, /*nPQActivationHeight=*/100, /*nECDSASunsetHeight=*/200);
        return std::make_pair(ok, state.GetRejectReason());
    };

    const CScript pq_script = CScript() << std::vector<unsigned char>(32, 0x11) << OP_CHECKPQCSIG;
    const auto [pq_ok, pq_reason] = run_p2wsh(pq_script);
    BOOST_CHECK_MESSAGE(pq_ok, pq_reason);

    const auto [bad_binding_ok, bad_binding_reason] = run_p2wsh(pq_script, /*corrupt_hash=*/true);
    BOOST_CHECK(!bad_binding_ok);
    BOOST_CHECK_EQUAL(bad_binding_reason, "bad-ecdsa-sunset");

    const auto [legacy_ok, legacy_reason] = run_p2wsh(CScript() << OP_TRUE);
    BOOST_CHECK(!legacy_ok);
    BOOST_CHECK_EQUAL(legacy_reason, "bad-ecdsa-sunset");

    // P2SH-P2WSH nested PQ is also a PQ spend after the ECDSA sunset.
    const auto run_p2sh_p2wsh = [&](const CScript& witness_script, bool corrupt_hash = false) {
        uint256 witness_hash;
        CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(witness_hash.begin());
        const CScript redeem_script = CScript() << OP_0 << ToByteVector(witness_hash);
        const std::vector<unsigned char> redeem_bytes(redeem_script.begin(), redeem_script.end());
        CScript p2sh_script = CScript() << OP_HASH160
                                        << ToByteVector(Hash160(redeem_bytes))
                                        << OP_EQUAL;
        if (corrupt_hash) p2sh_script[2] ^= 0x01;

        const COutPoint prevout{TxidFromString("0x9005"), 0};
        CCoinsViewTest base;
        base.Add(prevout, Coin(CTxOut(1000, p2sh_script), 100, false));
        CCoinsViewCache view{&base};

        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.emplace_back(prevout,
                             CScript() << std::vector<unsigned char>(redeem_script.begin(), redeem_script.end()),
                             0xffffffff);
        mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
        mtx.vin[0].scriptWitness.stack.emplace_back(witness_script.begin(), witness_script.end());
        const CTransaction tx{mtx};

        TxValidationState state;
        CAmount fee = -1;
        const bool ok = Consensus::CheckTxInputs(tx, state, view, 200, fee,
            0, max_height, max_height, max_height, /*nPQActivationHeight=*/100, /*nECDSASunsetHeight=*/200);
        return std::make_pair(ok, state.GetRejectReason());
    };

    const auto [nested_pq_ok, nested_pq_reason] = run_p2sh_p2wsh(pq_script);
    BOOST_CHECK_MESSAGE(nested_pq_ok, nested_pq_reason);

    const auto [nested_bad_hash_ok, nested_bad_hash_reason] = run_p2sh_p2wsh(pq_script, /*corrupt_hash=*/true);
    BOOST_CHECK(!nested_bad_hash_ok);
    BOOST_CHECK_EQUAL(nested_bad_hash_reason, "bad-ecdsa-sunset");

    const auto [nested_legacy_ok, nested_legacy_reason] = run_p2sh_p2wsh(CScript() << OP_TRUE);
    BOOST_CHECK(!nested_legacy_ok);
    BOOST_CHECK_EQUAL(nested_legacy_reason, "bad-ecdsa-sunset");

    // P2TR and P2PK creation is rejected at PQ activation.
    const CScript p2tr_script = CScript() << OP_1 << std::vector<unsigned char>(32, 0x11);
    const CScript p2pk_script = CScript() << std::vector<unsigned char>(33, 0x02) << OP_CHECKSIG;
    for (const CScript& output_script : {p2tr_script, p2pk_script}) {
        const COutPoint prevout{TxidFromString("0x9004"), 0};
        CCoinsViewTest base;
        base.Add(prevout, MakeExplicitCoin(1000, 100));
        CCoinsViewCache view{&base};

        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.emplace_back(prevout, CScript(), 0xffffffff);
        mtx.vout.emplace_back(1000, output_script);
        const CTransaction tx{mtx};

        TxValidationState state;
        CAmount fee = -1;
        BOOST_CHECK(!Consensus::CheckTxInputs(tx, state, view, 200, fee,
            0, max_height, max_height, max_height, /*nPQActivationHeight=*/200, max_height));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-pq-legacy-output");
    }
}

BOOST_AUTO_TEST_SUITE_END()
