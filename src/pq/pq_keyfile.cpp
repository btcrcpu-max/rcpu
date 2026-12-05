// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/pq_keyfile.h>

#include <crypto/aes.h>
#include <crypto/hmac_sha256.h>
#include <crypto/hmac_sha512.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <pq/mldsa65/mldsa65.h>
#include <pq/pq_script.h>
#include <random.h>
#include <support/cleanse.h>
#include <util/strencodings.h>

#include <univalue.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace pq {
namespace {

constexpr int KEYFILE_VERSION{1};
constexpr int KDF_ITERATIONS{200000};
constexpr size_t SALT_SIZE{16};
constexpr size_t SECRET_KEY_SIZE{4032};
constexpr size_t MAC_SIZE{32};
constexpr char KEYFILE_DOMAIN[]{"RCPU-PQ-KEYFILE-v1"};
constexpr std::streamoff MAX_KEYFILE_SIZE{1024 * 1024};

bool DeriveKeys(const std::string& password, const std::vector<unsigned char>& salt,
                std::vector<unsigned char>& derived, std::string& error)
{
    // PBKDF2-HMAC-SHA512, 64-byte output. Implemented with the in-tree HMAC so
    // the standalone PQ tool does not need an OpenSSL link dependency.
    (void)error;
    derived.assign(64, 0);
    for (uint32_t block = 1; block <= 2; ++block) {
        unsigned char block_be[4] = {
            static_cast<unsigned char>((block >> 24) & 0xff),
            static_cast<unsigned char>((block >> 16) & 0xff),
            static_cast<unsigned char>((block >> 8) & 0xff),
            static_cast<unsigned char>(block & 0xff),
        };
        unsigned char u[CHMAC_SHA512::OUTPUT_SIZE];
        unsigned char t[CHMAC_SHA512::OUTPUT_SIZE];
        {
            CHMAC_SHA512 hmac(reinterpret_cast<const unsigned char*>(password.data()), password.size());
            hmac.Write(salt.data(), salt.size());
            hmac.Write(block_be, sizeof(block_be));
            hmac.Finalize(u);
        }
        std::memcpy(t, u, sizeof(t));
        for (int i = 1; i < KDF_ITERATIONS; ++i) {
            CHMAC_SHA512 hmac(reinterpret_cast<const unsigned char*>(password.data()), password.size());
            hmac.Write(u, sizeof(u));
            hmac.Finalize(u);
            for (size_t j = 0; j < sizeof(t); ++j) t[j] ^= u[j];
        }
        std::memcpy(derived.data() + (block - 1) * CHMAC_SHA512::OUTPUT_SIZE, t, sizeof(t));
        memory_cleanse(u, sizeof(u));
        memory_cleanse(t, sizeof(t));
    }
    return true;
}

void ComputeMac(const std::vector<unsigned char>& key,
                const std::vector<unsigned char>& salt,
                const std::vector<unsigned char>& iv,
                const std::vector<unsigned char>& ciphertext,
                unsigned char out[MAC_SIZE])
{
    CHMAC_SHA256 hmac(key.data(), key.size());
    hmac.Write(reinterpret_cast<const unsigned char*>(KEYFILE_DOMAIN), sizeof(KEYFILE_DOMAIN) - 1);
    hmac.Write(salt.data(), salt.size());
    hmac.Write(iv.data(), iv.size());
    hmac.Write(ciphertext.data(), ciphertext.size());
    hmac.Finalize(out);
}

bool ConstantTimeEqual(const unsigned char* a, const unsigned char* b, size_t len)
{
    unsigned char diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool ParseHexField(const UniValue& obj, const char* name, std::vector<unsigned char>& out, std::string& error)
{
    if (!obj.exists(name) || !obj[name].isStr()) {
        error = std::string("PQ key file is missing ") + name;
        return false;
    }
    const std::string hex = obj[name].get_str();
    if (!IsHex(hex) || hex.size() % 2 != 0) {
        error = std::string("PQ key file has invalid ") + name;
        return false;
    }
    out = ParseHex(hex);
    return true;
}

} // namespace

bool PQAddressForKey(const std::vector<unsigned char>& pubkey, std::string& address, std::string& error)
{
    if (pubkey.size() != MLDSA65_PUBKEY_SIZE) {
        error = "ML-DSA-65 public key must be 1952 bytes";
        return false;
    }
    const CScript script = BuildPQWitnessScript(Span<const unsigned char>{pubkey.data(), pubkey.size()});
    if (script.empty()) {
        error = "could not build PQ witness script";
        return false;
    }
    uint256 script_hash;
    CSHA256().Write(script.data(), script.size()).Finalize(script_hash.begin());
    address = EncodeDestination(WitnessV0ScriptHash(script_hash));
    return true;
}

bool WritePQKeyFile(const std::string& path, const PQKeyFile& key, const std::string& password, std::string& error)
{
    if (key.pubkey.size() != MLDSA65_PUBKEY_SIZE || key.seckey.size() != SECRET_KEY_SIZE) {
        error = "invalid ML-DSA-65 key sizes";
        return false;
    }
    if (password.empty()) {
        error = "PQ key file password must not be empty";
        return false;
    }
    std::string derived_address;
    if (!PQAddressForKey(key.pubkey, derived_address, error)) return false;
    if (!key.address.empty() && key.address != derived_address) {
        error = "PQ key address does not match the public key";
        return false;
    }

    std::vector<unsigned char> salt(SALT_SIZE);
    std::vector<unsigned char> iv(AES_BLOCKSIZE);
    GetStrongRandBytes(salt);
    GetStrongRandBytes(iv);

    std::vector<unsigned char> derived;
    if (!DeriveKeys(password, salt, derived, error)) return false;
    std::vector<unsigned char> enc_key(derived.begin(), derived.begin() + 32);
    std::vector<unsigned char> mac_key(derived.begin() + 32, derived.end());

    std::vector<unsigned char> ciphertext(key.seckey.size() + AES_BLOCKSIZE);
    const AES256CBCEncrypt enc(enc_key.data(), iv.data(), true);
    const int ciphertext_size = enc.Encrypt(key.seckey.data(), static_cast<int>(key.seckey.size()), ciphertext.data());
    if (ciphertext_size <= 0) {
        error = "PQ key encryption failed";
        return false;
    }
    ciphertext.resize(ciphertext_size);

    unsigned char mac[MAC_SIZE];
    ComputeMac(mac_key, salt, iv, ciphertext, mac);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("version", KEYFILE_VERSION);
    obj.pushKV("address", derived_address);
    obj.pushKV("pubkey", HexStr(key.pubkey));
    obj.pushKV("kdf", "pbkdf2-hmac-sha512");
    obj.pushKV("iterations", KDF_ITERATIONS);
    obj.pushKV("salt", HexStr(salt));
    obj.pushKV("iv", HexStr(iv));
    obj.pushKV("ciphertext", HexStr(ciphertext));
    obj.pushKV("mac", HexStr(Span<const unsigned char>{mac, MAC_SIZE}));

    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        error = "cannot open PQ key file for writing";
        return false;
    }
    file << obj.write() << "\n";
    file.close();
    if (!file) {
        error = "cannot write PQ key file";
        return false;
    }
#ifndef _WIN32
    if (chmod(path.c_str(), S_IRUSR | S_IWUSR) != 0) {
        error = "PQ key file was written but chmod 0600 failed";
        return false;
    }
#endif
    memory_cleanse(derived.data(), derived.size());
    memory_cleanse(enc_key.data(), enc_key.size());
    memory_cleanse(mac_key.data(), mac_key.size());
    return true;
}

bool ReadPQKeyFile(const std::string& path, const std::string& password, PQKeyFile& key, std::string& error)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        error = "cannot open PQ key file";
        return false;
    }
    file.seekg(0, std::ios::end);
    const std::streamoff size = file.tellg();
    if (size <= 0 || size > MAX_KEYFILE_SIZE) {
        error = "PQ key file has an invalid size";
        return false;
    }
    file.seekg(0, std::ios::beg);
    const std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (!file) {
        error = "cannot read PQ key file";
        return false;
    }

    UniValue obj;
    if (!obj.read(content) || !obj.isObject()) {
        error = "PQ key file is not valid JSON";
        return false;
    }
    if (!obj.exists("version") || !obj["version"].isNum() || obj["version"].getInt<int>() != KEYFILE_VERSION) {
        error = "unsupported PQ key file version";
        return false;
    }
    if (!obj.exists("address") || !obj["address"].isStr()) {
        error = "PQ key file is missing address";
        return false;
    }

    std::vector<unsigned char> pubkey, salt, iv, ciphertext, stored_mac;
    if (!ParseHexField(obj, "pubkey", pubkey, error) ||
        !ParseHexField(obj, "salt", salt, error) ||
        !ParseHexField(obj, "iv", iv, error) ||
        !ParseHexField(obj, "ciphertext", ciphertext, error) ||
        !ParseHexField(obj, "mac", stored_mac, error)) {
        return false;
    }
    if (pubkey.size() != MLDSA65_PUBKEY_SIZE || salt.size() != SALT_SIZE ||
        iv.size() != AES_BLOCKSIZE || ciphertext.empty() || ciphertext.size() % AES_BLOCKSIZE != 0 ||
        stored_mac.size() != MAC_SIZE) {
        error = "PQ key file has invalid field sizes";
        return false;
    }
    if (!obj.exists("iterations") || !obj["iterations"].isNum() ||
        obj["iterations"].getInt<int>() != KDF_ITERATIONS) {
        error = "PQ key file has unsupported KDF parameters";
        return false;
    }

    std::vector<unsigned char> derived;
    if (!DeriveKeys(password, salt, derived, error)) return false;
    std::vector<unsigned char> enc_key(derived.begin(), derived.begin() + 32);
    std::vector<unsigned char> mac_key(derived.begin() + 32, derived.end());

    unsigned char mac[MAC_SIZE];
    ComputeMac(mac_key, salt, iv, ciphertext, mac);
    if (!ConstantTimeEqual(mac, stored_mac.data(), MAC_SIZE)) {
        error = "PQ key file password is wrong or the file was modified";
        return false;
    }

    std::vector<unsigned char> plaintext(ciphertext.size() + AES_BLOCKSIZE);
    const AES256CBCDecrypt dec(enc_key.data(), iv.data(), true);
    const int plaintext_size = dec.Decrypt(ciphertext.data(), static_cast<int>(ciphertext.size()), plaintext.data());
    if (plaintext_size != static_cast<int>(SECRET_KEY_SIZE)) {
        error = "PQ key file secret key has an invalid size";
        return false;
    }
    plaintext.resize(plaintext_size);

    std::string derived_address;
    if (!PQAddressForKey(pubkey, derived_address, error)) return false;
    if (derived_address != obj["address"].get_str()) {
        error = "PQ key file address does not match the public key";
        return false;
    }

    key.pubkey = std::move(pubkey);
    key.seckey = std::move(plaintext);
    key.address = std::move(derived_address);

    memory_cleanse(derived.data(), derived.size());
    memory_cleanse(enc_key.data(), enc_key.size());
    memory_cleanse(mac_key.data(), mac_key.size());
    return true;
}

} // namespace pq
