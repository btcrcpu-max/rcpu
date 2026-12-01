// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/key_io_invalid.json.h>
#include <test/data/key_io_valid.json.h>

#include <bech32.h>
#include <key.h>
#include <key_io.h>
#include <script/script.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <stdexcept>

#include <algorithm>
#include <cctype>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

BOOST_FIXTURE_TEST_SUITE(key_io_tests, BasicTestingSetup)

// Goal: check that parsed keys match test payload
BOOST_AUTO_TEST_CASE(key_io_valid_parse)
{
    UniValue tests = read_json(json_tests::key_io_valid);
    CKey privkey;
    CTxDestination destination;
    SelectParams(ChainType::RCPUMAIN);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 3) { // Allow for extra stuff (useful for comments)
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();
        const std::vector<std::byte> exp_payload{ParseHex<std::byte>(test[1].get_str())};
        const UniValue &metadata = test[2].get_obj();
        bool isPrivkey = metadata.find_value("isPrivkey").get_bool();
        SelectParams(ChainTypeFromString(metadata.find_value("chain").get_str()).value());
        bool try_case_flip = metadata.find_value("tryCaseFlip").isNull() ? false : metadata.find_value("tryCaseFlip").get_bool();
        if (isPrivkey) {
            bool isCompressed = metadata.find_value("isCompressed").get_bool();
            // Must be valid private key
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(privkey.IsValid(), "!IsValid:" + strTest);
            BOOST_CHECK_MESSAGE(privkey.IsCompressed() == isCompressed, "compressed mismatch:" + strTest);
            BOOST_CHECK_MESSAGE(Span{privkey} == Span{exp_payload}, "key mismatch:" + strTest);

            // Private key must be invalid public key
            destination = DecodeDestination(exp_base58string);
            BOOST_CHECK_MESSAGE(!IsValidDestination(destination), "IsValid privkey as pubkey:" + strTest);
        } else {
            // Must be valid public key
            destination = DecodeDestination(exp_base58string);
            CScript script = GetScriptForDestination(destination);
            BOOST_CHECK_MESSAGE(IsValidDestination(destination), "!IsValid:" + strTest);
            BOOST_CHECK_EQUAL(HexStr(script), HexStr(exp_payload));

            // Try flipped case version
            for (char& c : exp_base58string) {
                if (c >= 'a' && c <= 'z') {
                    c = (c - 'a') + 'A';
                } else if (c >= 'A' && c <= 'Z') {
                    c = (c - 'A') + 'a';
                }
            }
            destination = DecodeDestination(exp_base58string);
            BOOST_CHECK_MESSAGE(IsValidDestination(destination) == try_case_flip, "!IsValid case flipped:" + strTest);
            if (IsValidDestination(destination)) {
                script = GetScriptForDestination(destination);
                BOOST_CHECK_EQUAL(HexStr(script), HexStr(exp_payload));
            }

            // Public key must be invalid private key
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(!privkey.IsValid(), "IsValid pubkey as privkey:" + strTest);
        }
    }
}

// Goal: check that generated keys match test vectors
BOOST_AUTO_TEST_CASE(key_io_valid_gen)
{
    UniValue tests = read_json(json_tests::key_io_valid);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 3) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();
        std::vector<unsigned char> exp_payload = ParseHex(test[1].get_str());
        const UniValue &metadata = test[2].get_obj();
        bool isPrivkey = metadata.find_value("isPrivkey").get_bool();
        SelectParams(ChainTypeFromString(metadata.find_value("chain").get_str()).value());
        if (isPrivkey) {
            bool isCompressed = metadata.find_value("isCompressed").get_bool();
            CKey key;
            key.Set(exp_payload.begin(), exp_payload.end(), isCompressed);
            assert(key.IsValid());
            BOOST_CHECK_MESSAGE(EncodeSecret(key) == exp_base58string, "result mismatch: " + strTest);
        } else {
            CTxDestination dest;
            CScript exp_script(exp_payload.begin(), exp_payload.end());
            BOOST_CHECK(ExtractDestination(exp_script, dest));
            std::string address = EncodeDestination(dest);

            BOOST_CHECK_EQUAL(address, exp_base58string);
        }
    }

    SelectParams(ChainType::RCPUMAIN);
}


// Goal: check that base58 parsing code is robust against a variety of corrupted data
BOOST_AUTO_TEST_CASE(key_io_invalid)
{
    UniValue tests = read_json(json_tests::key_io_invalid); // Negative testcases
    CKey privkey;
    CTxDestination destination;

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 1) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        std::string exp_base58string = test[0].get_str();

        // must be invalid as public and as private key
        for (const auto& chain : {ChainType::RCPUMAIN, ChainType::RCPUTESTNET, ChainType::SIGNET, ChainType::RCPUREGTEST}) {
            SelectParams(chain);
            destination = DecodeDestination(exp_base58string);
            BOOST_CHECK_MESSAGE(!IsValidDestination(destination), "IsValid pubkey in mainnet:" + strTest);
            privkey = DecodeSecret(exp_base58string);
            BOOST_CHECK_MESSAGE(!privkey.IsValid(), "IsValid privkey in mainnet:" + strTest);
        }
    }
}

BOOST_AUTO_TEST_CASE(key_io_mainnet_disabled)
{
    BOOST_CHECK_THROW(SelectParams(ChainType::MAIN), std::runtime_error);
    SelectParams(ChainType::RCPUMAIN);

    CKey key;
    key.MakeNewKey(true);
    BOOST_REQUIRE(key.IsValid());
    BOOST_CHECK(EncodeSecret(key).empty());

    const std::string test_wif{"92ZdE5HoLafywnTBbzPxbvRmp75pSfzvdU3XaZGh1cToipgdHVh"};
    SelectParams(ChainType::RCPUTESTNET);
    BOOST_REQUIRE(DecodeSecret(test_wif).IsValid());
    SelectParams(ChainType::RCPUMAIN);
    BOOST_CHECK(!DecodeSecret(test_wif).IsValid());
}

// RCPU CT: confidential address (rcpux1...) round-trip and validation tests.
BOOST_AUTO_TEST_CASE(confidential_address_roundtrip)
{
    SelectParams(ChainType::RCPUMAIN);
    CKey key;
    key.MakeNewKey(true);
    BOOST_REQUIRE(key.IsValid());
    BOOST_REQUIRE(key.IsCompressed());

    // Build a ConfidentialKeyHash and encode it.
    WitnessV0KeyHash spend(key.GetPubKey());
    CPubKey pk = key.GetPubKey();
    CTxDestination conf_dest = ConfidentialKeyHash(spend, pk);
    std::string addr = EncodeDestination(conf_dest);
    BOOST_CHECK(addr.substr(0, 6) == "rcpux1");

    // Decode must restore the exact destination.
    std::string error_str;
    CTxDestination decoded = DecodeDestination(addr, error_str);
    BOOST_CHECK_MESSAGE(IsValidDestination(decoded), error_str);
    const auto* ckh = std::get_if<ConfidentialKeyHash>(&decoded);
    BOOST_REQUIRE_MESSAGE(ckh != nullptr, "Decoded is not ConfidentialKeyHash");
    BOOST_CHECK(ckh->GetSpend() == spend);
    BOOST_CHECK(ckh->GetBlinding() == pk);
    BOOST_CHECK(ckh->IsBlindingKeyBound());

    // Re-encode must produce the same address.
    BOOST_CHECK_EQUAL(EncodeDestination(decoded), addr);

    // BIP-173: all-uppercase is valid, mixed case is not.
    std::string upper = addr;
    std::transform(upper.begin(), upper.end(), upper.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    CTxDestination decoded_upper = DecodeDestination(upper, error_str);
    BOOST_CHECK_MESSAGE(IsValidDestination(decoded_upper), error_str);
    BOOST_CHECK_EQUAL(EncodeDestination(decoded_upper), addr);

    std::string mixed = addr;
    mixed[3] = static_cast<char>(std::toupper(static_cast<unsigned char>(mixed[3])));
    BOOST_CHECK(!IsValidDestination(DecodeDestination(mixed, error_str)));

    // Regtest HRP must differ.
    SelectParams(ChainType::RCPUREGTEST);
    CTxDestination reg_dest = ConfidentialKeyHash(spend, pk);
    std::string reg_addr = EncodeDestination(reg_dest);
    BOOST_CHECK(reg_addr.substr(0, 7) == "rrcpux1");
}

BOOST_AUTO_TEST_CASE(confidential_address_wrong_hrp)
{
    // A mainnet rcpux1 address must be invalid on RCPU regtest, and vice versa.
    SelectParams(ChainType::RCPUMAIN);
    CKey key;
    key.MakeNewKey(true);
    WitnessV0KeyHash spend(key.GetPubKey());
    std::string main_addr = EncodeDestination(ConfidentialKeyHash(spend, key.GetPubKey()));

    std::string error_str;
    SelectParams(ChainType::RCPUREGTEST);
    BOOST_CHECK_MESSAGE(!IsValidDestination(DecodeDestination(main_addr, error_str)),
                        error_str);
}

BOOST_AUTO_TEST_CASE(confidential_address_uncompressed)
{
    SelectParams(ChainType::RCPUMAIN);
    CKey key;
    key.MakeNewKey(false);
    BOOST_REQUIRE(!key.IsCompressed());

    WitnessV0KeyHash spend(key.GetPubKey());
    // Encoding must refuse to produce a confidential address for uncompressed keys.
    std::string addr = EncodeConfidentialAddress(spend, key.GetPubKey(), Params());
    BOOST_CHECK(addr.empty());
}

BOOST_AUTO_TEST_CASE(confidential_address_hash_mismatch)
{
    SelectParams(ChainType::RCPUMAIN);
    CKey spend_key;
    spend_key.MakeNewKey(true);
    CKey blind_key;
    blind_key.MakeNewKey(true);

    WitnessV0KeyHash spend(spend_key.GetPubKey());

    // WAL-01: a pubkey that is not the spend key is a view key and is encoded
    // with the version 0x01 layout instead of being rejected.
    std::string addr = EncodeConfidentialAddress(spend, blind_key.GetPubKey(), Params());
    BOOST_REQUIRE(!addr.empty());
    std::string error_str;
    CTxDestination decoded = DecodeDestination(addr, error_str);
    BOOST_CHECK_MESSAGE(IsValidDestination(decoded), error_str);
    const auto* ckh = std::get_if<ConfidentialKeyHash>(&decoded);
    BOOST_REQUIRE(ckh != nullptr);
    BOOST_CHECK(ckh->GetSpend() == spend);
    BOOST_CHECK(ckh->GetBlinding() == blind_key.GetPubKey());
    BOOST_CHECK_EQUAL(static_cast<int>(ckh->GetConfidentialVersion()), 1);
    BOOST_CHECK(!ckh->IsBlindingKeyBound());

    // A normally derived 0x01 view key is also unbound on the wire and must
    // trigger the same runtime confirmation as an attacker-substituted key.
    const CKey view_key = DeriveViewKey(spend_key);
    const std::string view_addr = EncodeConfidentialAddress(spend, view_key.GetPubKey(), Params());
    CTxDestination view_dest = DecodeDestination(view_addr, error_str);
    const auto* view_conf = std::get_if<ConfidentialKeyHash>(&view_dest);
    BOOST_REQUIRE(view_conf != nullptr);
    BOOST_CHECK_EQUAL(static_cast<int>(view_conf->GetConfidentialVersion()), 1);
    BOOST_CHECK(!view_conf->IsBlindingKeyBound());

    // Legacy version 0x00 still round-trips unchanged and needs no warning.
    std::string legacy = EncodeConfidentialAddress(spend, spend_key.GetPubKey(), Params());
    BOOST_REQUIRE(!legacy.empty());
    CTxDestination legacy_dest = DecodeDestination(legacy, error_str);
    BOOST_CHECK_MESSAGE(IsValidDestination(legacy_dest), error_str);
    const auto* legacy_conf = std::get_if<ConfidentialKeyHash>(&legacy_dest);
    BOOST_REQUIRE(legacy_conf != nullptr);
    BOOST_CHECK_EQUAL(static_cast<int>(legacy_conf->GetConfidentialVersion()), 0);
    BOOST_CHECK(legacy_conf->IsBlindingKeyBound());

    // A non-canonical but historically accepted 0x01 payload can also repeat
    // the spend key. Preserve its wire version instead of re-encoding as 0x00.
    std::vector<unsigned char> payload{0x01};
    payload.insert(payload.end(), spend.begin(), spend.end());
    const CPubKey spend_pub = spend_key.GetPubKey();
    payload.insert(payload.end(), spend_pub.begin(), spend_pub.end());
    std::vector<unsigned char> data;
    const bool converted = ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, payload.begin(), payload.end());
    BOOST_REQUIRE(converted);
    const std::string same_key_v1 = bech32::Encode(bech32::Encoding::BECH32M, Params().ConfidentialBech32HRP(), data);
    const CTxDestination same_key_v1_dest = DecodeDestination(same_key_v1, error_str);
    const auto* same_key_v1_conf = std::get_if<ConfidentialKeyHash>(&same_key_v1_dest);
    BOOST_REQUIRE_MESSAGE(same_key_v1_conf != nullptr, error_str);
    BOOST_CHECK_EQUAL(static_cast<int>(same_key_v1_conf->GetConfidentialVersion()), 1);
    BOOST_CHECK(same_key_v1_conf->IsBlindingKeyBound());
    BOOST_CHECK_EQUAL(EncodeDestination(same_key_v1_dest), same_key_v1);
}

BOOST_AUTO_TEST_CASE(confidential_address_bound_view_key_v2)
{
    SelectParams(ChainType::RCPUMAIN);
    CKey spend_key;
    spend_key.MakeNewKey(true);
    const CKey view_key = DeriveViewKey(spend_key);
    const WitnessV0KeyHash spend(spend_key.GetPubKey());

    std::vector<unsigned char> proof;
    BOOST_REQUIRE(CreateConfidentialViewKeyProof(spend_key, spend, view_key.GetPubKey(), proof));
    BOOST_REQUIRE_EQUAL(proof.size(), CONFIDENTIAL_VIEW_KEY_PROOF_SIZE);
    const ConfidentialKeyHash bound(spend, view_key.GetPubKey(), proof);
    BOOST_CHECK(bound.IsBlindingKeyBound());

    const std::string addr = EncodeDestination(bound);
    BOOST_REQUIRE(!addr.empty());
    std::string error_str;
    const CTxDestination decoded = DecodeDestination(addr, error_str);
    const auto* conf = std::get_if<ConfidentialKeyHash>(&decoded);
    BOOST_REQUIRE_MESSAGE(conf != nullptr, error_str);
    BOOST_CHECK_EQUAL(static_cast<int>(conf->GetConfidentialVersion()), 2);
    BOOST_CHECK(conf->IsBlindingKeyBound());
    BOOST_CHECK(conf->GetViewKeyProof() == proof);
    BOOST_CHECK_EQUAL(EncodeDestination(decoded), addr);

    // Any change to the view key, spend program, or signature invalidates the
    // proof. Constructing or decoding a poisoned v2 address must fail closed.
    std::vector<unsigned char> bad_proof = proof;
    bad_proof[10] ^= 1;
    BOOST_CHECK_THROW(ConfidentialKeyHash(spend, view_key.GetPubKey(), bad_proof), std::invalid_argument);

    CKey poisoned_key;
    poisoned_key.MakeNewKey(true);
    const CPubKey poisoned_view = poisoned_key.GetPubKey();
    BOOST_CHECK(!VerifyConfidentialViewKeyProof(spend, poisoned_view, proof));
    std::vector<unsigned char> payload{0x02};
    payload.insert(payload.end(), spend.begin(), spend.end());
    payload.insert(payload.end(), poisoned_view.begin(), poisoned_view.end());
    payload.insert(payload.end(), proof.begin(), proof.end());
    std::vector<unsigned char> data;
    BOOST_REQUIRE((ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, payload.begin(), payload.end())));
    const std::string poisoned_addr = bech32::Encode(bech32::Encoding::BECH32M, Params().ConfidentialBech32HRP(), data);
    CTxDestination poisoned_dest;
    CPubKey poisoned_pub;
    BOOST_CHECK(!DecodeConfidentialAddress(poisoned_addr, Params(), poisoned_dest, poisoned_pub, error_str));
    BOOST_CHECK_EQUAL(error_str, "View key proof does not match the spend program of the confidential address");
    BOOST_CHECK(!IsValidDestination(poisoned_dest));
}

BOOST_AUTO_TEST_CASE(confidential_address_rejects_invalid_view_pubkey)
{
    SelectParams(ChainType::RCPUMAIN);
    CKey spend_key;
    spend_key.MakeNewKey(true);
    const WitnessV0KeyHash spend(spend_key.GetPubKey());

    // Valid compressed-key shape, but X is greater than the secp256k1 field
    // modulus. IsValid() alone would accept this; address decoding must not.
    std::vector<unsigned char> payload{0x01};
    payload.insert(payload.end(), spend.begin(), spend.end());
    payload.push_back(0x02);
    payload.insert(payload.end(), CPubKey::COMPRESSED_SIZE - 1, 0xff);
    std::vector<unsigned char> data;
    BOOST_REQUIRE((ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, payload.begin(), payload.end())));
    const std::string addr = bech32::Encode(bech32::Encoding::BECH32M, Params().ConfidentialBech32HRP(), data);

    CTxDestination decoded;
    CPubKey pubkey;
    std::string error_str;
    BOOST_CHECK(!DecodeConfidentialAddress(addr, Params(), decoded, pubkey, error_str));
    BOOST_CHECK_EQUAL(error_str, "Invalid public key in confidential address");
    BOOST_CHECK(!IsValidDestination(decoded));
}

BOOST_AUTO_TEST_CASE(confidential_derive_view_key)
{
    CKey spend;
    spend.MakeNewKey(true);
    const CKey view = DeriveViewKey(spend);
    BOOST_REQUIRE(view.IsValid());
    BOOST_CHECK(view.GetPubKey().IsCompressed());
    // Deterministic and distinct from the spend key.
    BOOST_CHECK(DeriveViewKey(spend).GetPubKey() == view.GetPubKey());
    BOOST_CHECK(view.GetPubKey() != spend.GetPubKey());
    BOOST_CHECK(!(Span{view} == Span{spend}));
}

BOOST_AUTO_TEST_SUITE_END()
