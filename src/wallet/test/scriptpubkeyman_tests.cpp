// Copyright (c) 2020-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <key.h>
#include <test/util/setup_common.h>
#include <script/solver.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>
#include <wallet/test/util.h>

#include <boost/test/unit_test.hpp>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(scriptpubkeyman_tests, BasicTestingSetup)

// Test LegacyScriptPubKeyMan::CanProvide behavior, making sure it returns true
// for recognized scripts even when keys may not be available for signing.
BOOST_AUTO_TEST_CASE(CanProvide)
{
    // Set up wallet and keyman variables.
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    // Make a 1 of 2 multisig script
    std::vector<CKey> keys(2);
    std::vector<CPubKey> pubkeys;
    for (CKey& key : keys) {
        key.MakeNewKey(true);
        pubkeys.emplace_back(key.GetPubKey());
    }
    CScript multisig_script = GetScriptForMultisig(1, pubkeys);
    CScript p2sh_script = GetScriptForDestination(ScriptHash(multisig_script));
    SignatureData data;

    // Verify the p2sh(multisig) script is not recognized until the multisig
    // script is added to the keystore to make it solvable
    BOOST_CHECK(!keyman.CanProvide(p2sh_script, data));
    keyman.AddCScript(multisig_script);
    BOOST_CHECK(keyman.CanProvide(p2sh_script, data));
}

BOOST_AUTO_TEST_CASE(confidential_destination_has_bound_view_key)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    BOOST_CHECK(wallet.LoadWallet() == DBErrors::LOAD_OK);
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetupDescriptorScriptPubKeyMans();
    }

    // ExpandFromCache contains no private keys. The implementation must use
    // the descriptor's private expansion path instead of silently emitting 0x00.
    auto result = wallet.GetNewDestination(OutputType::CONFIDENTIAL, "");
    BOOST_REQUIRE(result.has_value());
    const auto* conf = std::get_if<ConfidentialKeyHash>(&result.value());
    BOOST_REQUIRE(conf != nullptr);
    BOOST_CHECK_EQUAL(static_cast<int>(conf->GetConfidentialVersion()), 2);
    BOOST_CHECK(conf->IsBlindingKeyBound());
    BOOST_CHECK(conf->GetBlinding().GetID() != ToKeyID(conf->GetSpend()));
    BOOST_CHECK(VerifyConfidentialViewKeyProof(conf->GetSpend(), conf->GetBlinding(), conf->GetViewKeyProof()));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
