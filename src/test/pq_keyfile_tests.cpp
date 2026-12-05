// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/pq_keyfile.h>
#include <chainparams.h>
#include <random.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

BOOST_AUTO_TEST_SUITE(pq_keyfile_tests)

BOOST_AUTO_TEST_CASE(encrypt_decrypt_and_wrong_password)
{
    SelectParams(ChainType::REGTEST);
    pq::PQKeyFile key;
    key.pubkey.resize(1952);
    key.seckey.resize(4032);
    GetStrongRandBytes(key.pubkey);
    GetStrongRandBytes(key.seckey);
    std::string error;
    BOOST_REQUIRE(pq::PQAddressForKey(key.pubkey, key.address, error));

    const std::filesystem::path path = std::filesystem::temp_directory_path() / "rcpu-pq-keyfile-test.json";
    std::filesystem::remove(path);

    const std::string password{"correct horse battery staple"};
    BOOST_REQUIRE_MESSAGE(pq::WritePQKeyFile(path.string(), key, password, error), error);
    BOOST_CHECK(std::filesystem::exists(path));

    pq::PQKeyFile read;
    BOOST_REQUIRE_MESSAGE(pq::ReadPQKeyFile(path.string(), password, read, error), error);
    BOOST_CHECK(read.pubkey == key.pubkey);
    BOOST_CHECK(read.seckey == key.seckey);
    BOOST_CHECK_EQUAL(read.address, key.address);

    pq::PQKeyFile wrong;
    BOOST_CHECK(!pq::ReadPQKeyFile(path.string(), "wrong password", wrong, error));
    BOOST_CHECK(!error.empty());

    std::ifstream file(path, std::ios::binary);
    const std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    BOOST_CHECK(content.find(HexStr(key.seckey)) == std::string::npos);

    std::filesystem::remove(path);
}

BOOST_AUTO_TEST_SUITE_END()
