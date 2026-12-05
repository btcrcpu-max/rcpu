// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/pq_keyfile.h>
#include <chainparams.h>
#include <random.h>
#include <support/allocators/secure.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

class ParamsGuard {
public:
    ParamsGuard() : m_old(Params().GetChainType()) { SelectParams(ChainType::REGTEST); }
    ~ParamsGuard() { SelectParams(m_old); }
private:
    ChainType m_old;
};

std::string ReadFile(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
}

void WriteFile(const std::filesystem::path& path, const std::string& content)
{
    {
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        file << content;
    }
#ifndef _WIN32
    std::filesystem::permissions(path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace);
#endif
}

bool ReplaceOnce(std::string& text, const std::string& from, const std::string& to)
{
    const size_t pos = text.find(from);
    if (pos == std::string::npos) return false;
    text.replace(pos, from.size(), to);
    return true;
}

SecureString MakePassword(const char* value)
{
    SecureString password;
    password.assign(value);
    return password;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_keyfile_tests)

BOOST_AUTO_TEST_CASE(encrypt_decrypt_and_tamper_detection)
{
    ParamsGuard params_guard;
    pq::PQKeyFile key;
    key.pubkey.resize(1952);
    key.seckey.resize(4032);
    GetStrongRandBytes(key.pubkey);
    GetStrongRandBytes(key.seckey);
    std::string error;
    BOOST_REQUIRE(pq::PQAddressForKey(key.pubkey, key.address, error));

    const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path path = std::filesystem::temp_directory_path() /
        ("rcpu-pq-keyfile-test-" + std::to_string(nonce) + ".json");
    std::filesystem::remove(path);

    const SecureString password = MakePassword("correct horse battery staple");
    BOOST_REQUIRE_MESSAGE(pq::WritePQKeyFile(path.string(), key, password, error), error);
    BOOST_CHECK(std::filesystem::exists(path));

    pq::PQKeyFile read;
    BOOST_REQUIRE_MESSAGE(pq::ReadPQKeyFile(path.string(), password, read, error), error);
    BOOST_CHECK(read.pubkey == key.pubkey);
    BOOST_CHECK(read.seckey == key.seckey);
    BOOST_CHECK_EQUAL(read.address, key.address);

    pq::PQKeyFile wrong;
    BOOST_CHECK(!pq::ReadPQKeyFile(path.string(), MakePassword("wrong password"), wrong, error));
    BOOST_CHECK(!error.empty());

    const std::string original = ReadFile(path);
    BOOST_CHECK(original.find(HexStr(key.seckey)) == std::string::npos);

    // A changed pubkey/address must fail even though the ciphertext and old
    // MAC are untouched: both fields are in the authenticated header.
    {
        std::string tampered = original;
        BOOST_REQUIRE(ReplaceOnce(tampered, HexStr(key.pubkey), HexStr(std::vector<unsigned char>(1952, 0x11))));
        BOOST_REQUIRE(ReplaceOnce(tampered, key.address, "rcpu1qauditonly"));
        WriteFile(path, tampered);
        pq::PQKeyFile bad;
        BOOST_CHECK(!pq::ReadPQKeyFile(path.string(), password, bad, error));
    }

    // A changed iteration count must fail.
    {
        std::string tampered = original;
        BOOST_REQUIRE(ReplaceOnce(tampered, "\"iterations\":200000", "\"iterations\":1"));
        WriteFile(path, tampered);
        pq::PQKeyFile bad;
        BOOST_CHECK(!pq::ReadPQKeyFile(path.string(), password, bad, error));
    }

    // A changed ciphertext must fail before decryption.
    {
        std::string tampered = original;
        const std::string marker = "\"ciphertext\":\"";
        const size_t pos = tampered.find(marker);
        BOOST_REQUIRE(pos != std::string::npos);
        const size_t value = pos + marker.size();
        BOOST_REQUIRE(value < tampered.size());
        tampered[value] = (tampered[value] == '0' ? '1' : '0');
        WriteFile(path, tampered);
        pq::PQKeyFile bad;
        BOOST_CHECK(!pq::ReadPQKeyFile(path.string(), password, bad, error));
    }

    // Truncated ciphertext must fail.
    {
        std::string tampered = original;
        const std::string marker = "\"ciphertext\":\"";
        const size_t pos = tampered.find(marker);
        BOOST_REQUIRE(pos != std::string::npos);
        const size_t end = tampered.find('"', pos + marker.size());
        BOOST_REQUIRE(end != std::string::npos && end >= pos + marker.size() + 2);
        tampered.erase(end - 2, 2);
        WriteFile(path, tampered);
        pq::PQKeyFile bad;
        BOOST_CHECK(!pq::ReadPQKeyFile(path.string(), password, bad, error));
    }

    std::filesystem::remove(path);
}

BOOST_AUTO_TEST_SUITE_END()
