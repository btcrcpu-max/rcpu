// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pqct/address.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <boost/test/unit_test.hpp>

#include <vector>

namespace {

pqct::PqctAddress MakeAddress()
{
    std::vector<unsigned char> spend_public(pq::MLDSA65_PUBKEY_SIZE);
    std::vector<unsigned char> spend_secret(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(
                            spend_public.data(), spend_secret.data()),
                        0);

    std::vector<unsigned char> note_public;
    std::vector<unsigned char> note_secret;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(note_public, note_secret));

    pqct::PqctAddress address;
    BOOST_REQUIRE(pqct::MakePqctAddress(
        Span<const unsigned char>{spend_public.data(), spend_public.size()},
        Span<const unsigned char>{note_public.data(), note_public.size()},
        address));
    return address;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_address_tests)

BOOST_AUTO_TEST_CASE(address_roundtrip_and_validation)
{
    const pqct::PqctAddress address = MakeAddress();
    BOOST_CHECK(pqct::IsValidPqctAddress(address));

    const std::vector<unsigned char> encoded = pqct::SerializePqctAddress(address);
    BOOST_REQUIRE(!encoded.empty());

    pqct::PqctAddress decoded;
    BOOST_REQUIRE(pqct::DeserializePqctAddress(encoded.data(), encoded.size(), decoded));
    BOOST_CHECK(decoded.version == address.version);
    BOOST_CHECK(decoded.spend_key_hash == address.spend_key_hash);
    BOOST_CHECK(decoded.note_public_key == address.note_public_key);

    auto bad_magic = encoded;
    bad_magic[0] ^= 0x01;
    BOOST_CHECK(!pqct::DeserializePqctAddress(bad_magic.data(), bad_magic.size(), decoded));

    auto bad_version = encoded;
    bad_version[8] = 3;
    BOOST_CHECK(!pqct::DeserializePqctAddress(bad_version.data(), bad_version.size(), decoded));

    auto bad_checksum = encoded;
    bad_checksum.back() ^= 0x01;
    BOOST_CHECK(!pqct::DeserializePqctAddress(bad_checksum.data(), bad_checksum.size(), decoded));

    auto truncated = encoded;
    truncated.pop_back();
    BOOST_CHECK(!pqct::DeserializePqctAddress(truncated.data(), truncated.size(), decoded));

    auto trailing = encoded;
    trailing.push_back(0);
    BOOST_CHECK(!pqct::DeserializePqctAddress(trailing.data(), trailing.size(), decoded));

    auto bad_address = address;
    bad_address.version = 3;
    BOOST_CHECK(!pqct::IsValidPqctAddress(bad_address));
    bad_address = address;
    bad_address.note_public_key.pop_back();
    BOOST_CHECK(!pqct::IsValidPqctAddress(bad_address));

    std::vector<unsigned char> short_spend(1, 0);
    pqct::PqctAddress rejected;
    BOOST_CHECK(!pqct::MakePqctAddress(
        Span<const unsigned char>{short_spend.data(), short_spend.size()},
        Span<const unsigned char>{address.note_public_key.data(),
                                  address.note_public_key.size()},
        rejected));
}

BOOST_AUTO_TEST_CASE(address_text_roundtrip_and_validation)
{
    const pqct::PqctAddress address = MakeAddress();
    const std::string text = pqct::EncodePqctAddressString(address);
    BOOST_REQUIRE(!text.empty());
    BOOST_CHECK(text.rfind("pqct1", 0) == 0);
    BOOST_CHECK_EQUAL(text.size(), 1681U);

    pqct::PqctAddress decoded;
    BOOST_REQUIRE(pqct::DecodePqctAddressString(text, decoded));
    BOOST_CHECK(decoded.version == address.version);
    BOOST_CHECK(decoded.spend_key_hash == address.spend_key_hash);
    BOOST_CHECK(decoded.note_public_key == address.note_public_key);

    auto bad_checksum = text;
    bad_checksum.back() = (bad_checksum.back() == 'A') ? 'B' : 'A';
    BOOST_CHECK(!pqct::DecodePqctAddressString(bad_checksum, decoded));

    auto bad_alphabet = text;
    bad_alphabet[10] = '!';
    BOOST_CHECK(!pqct::DecodePqctAddressString(bad_alphabet, decoded));

    auto bad_prefix = text;
    bad_prefix[0] = 'x';
    BOOST_CHECK(!pqct::DecodePqctAddressString(bad_prefix, decoded));

    BOOST_CHECK(!pqct::DecodePqctAddressString("", decoded));
    BOOST_CHECK(!pqct::DecodePqctAddressString("pqct1", decoded));

    pqct::PqctAddress invalid;
    invalid.version = 3;
    BOOST_CHECK(pqct::EncodePqctAddressString(invalid).empty());
}

BOOST_AUTO_TEST_CASE(script_pubkey_roundtrip_and_validation)
{
    const pqct::PqctAddress address = MakeAddress();
    const std::vector<unsigned char> script = pqct::SerializePqctScriptPubKey(address);
    BOOST_REQUIRE(!script.empty());

    pqct::PqctAddress parsed;
    BOOST_REQUIRE(pqct::ParsePqctScriptPubKey(script.data(), script.size(), parsed));
    BOOST_CHECK(parsed.spend_key_hash == address.spend_key_hash);
    BOOST_CHECK(parsed.note_public_key == address.note_public_key);

    auto bad_magic = script;
    bad_magic[0] ^= 0x01;
    BOOST_CHECK(!pqct::ParsePqctScriptPubKey(bad_magic.data(), bad_magic.size(), parsed));

    auto bad_version = script;
    bad_version[4] = 3;
    BOOST_CHECK(!pqct::ParsePqctScriptPubKey(bad_version.data(), bad_version.size(), parsed));

    auto truncated = script;
    truncated.pop_back();
    BOOST_CHECK(!pqct::ParsePqctScriptPubKey(truncated.data(), truncated.size(), parsed));

    auto trailing = script;
    trailing.push_back(0);
    BOOST_CHECK(!pqct::ParsePqctScriptPubKey(trailing.data(), trailing.size(), parsed));
}

BOOST_AUTO_TEST_SUITE_END()
