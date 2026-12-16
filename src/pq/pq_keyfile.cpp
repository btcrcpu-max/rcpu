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
#include <support/allocators/secure.h>
#include <support/cleanse.h>
#include <util/strencodings.h>
#include <util/windows_keyfile_acl.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

 #include <univalue.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace pq {
namespace {

constexpr int KEYFILE_VERSION{2};
constexpr int LEGACY_KEYFILE_VERSION{1};
constexpr uint32_t KDF_ITERATIONS{600000};
constexpr uint32_t LEGACY_KDF_ITERATIONS{200000};
constexpr size_t SALT_SIZE{16};
constexpr size_t SECRET_KEY_SIZE{4032};
constexpr size_t MAC_SIZE{32};
constexpr char KEYFILE_DOMAIN[]{"RCPU-PQ-KEYFILE-v1"};
constexpr std::streamoff MAX_KEYFILE_SIZE{1024 * 1024};

struct CleanseGuard {
    std::vector<unsigned char>& data;
    ~CleanseGuard()
    {
        if (!data.empty()) memory_cleanse(data.data(), data.size());
    }
};

void AppendU32(CHMAC_SHA256& hmac, uint32_t value)
{
    const unsigned char bytes[4] = {
        static_cast<unsigned char>((value >> 24) & 0xff),
        static_cast<unsigned char>((value >> 16) & 0xff),
        static_cast<unsigned char>((value >> 8) & 0xff),
        static_cast<unsigned char>(value & 0xff),
    };
    hmac.Write(bytes, sizeof(bytes));
}

void AppendField(CHMAC_SHA256& hmac, const unsigned char* data, size_t size)
{
    AppendU32(hmac, static_cast<uint32_t>(size));
    if (size != 0) hmac.Write(data, size);
}

void AppendField(CHMAC_SHA256& hmac, const std::vector<unsigned char>& data)
{
    AppendField(hmac, data.data(), data.size());
}

void AppendField(CHMAC_SHA256& hmac, const std::string& data)
{
    AppendField(hmac, reinterpret_cast<const unsigned char*>(data.data()), data.size());
}

bool DeriveKeys(const SecureString& password, const std::vector<unsigned char>& salt,
                uint32_t iterations, std::vector<unsigned char>& derived)
{
    // PBKDF2-HMAC-SHA512, 64-byte output. Implemented with the in-tree HMAC so
    // the standalone PQ tool does not need an OpenSSL link dependency.
    //
    // PBKDF2 output is T_1 || T_2 || ..., with hLen = 64 for SHA-512, so a
    // 64-byte key is exactly block 1. Only block index 1 may be computed: the
    // previous loop ran blocks 1 and 2 and copied the second block 64 bytes
    // past the end of `derived` (a 64-byte heap overflow on every key-file
    // read and write). The first block is unchanged, so existing key files
    // still decrypt.
    derived.assign(CHMAC_SHA512::OUTPUT_SIZE, 0);
    const unsigned char block_be[4] = {0x00, 0x00, 0x00, 0x01};
    unsigned char u[CHMAC_SHA512::OUTPUT_SIZE];
    unsigned char t[CHMAC_SHA512::OUTPUT_SIZE];
    {
        CHMAC_SHA512 hmac(reinterpret_cast<const unsigned char*>(password.data()), password.size());
        hmac.Write(salt.data(), salt.size());
        hmac.Write(block_be, sizeof(block_be));
        hmac.Finalize(u);
    }
    std::memcpy(t, u, sizeof(t));
    for (uint32_t i = 1; i < iterations; ++i) {
        CHMAC_SHA512 hmac(reinterpret_cast<const unsigned char*>(password.data()), password.size());
        hmac.Write(u, sizeof(u));
        hmac.Finalize(u);
        for (size_t j = 0; j < sizeof(t); ++j) t[j] ^= u[j];
    }
    std::memcpy(derived.data(), t, sizeof(t));
    memory_cleanse(u, sizeof(u));
    memory_cleanse(t, sizeof(t));
    return true;
}

void ComputeMac(const std::vector<unsigned char>& key,
                uint32_t version,
                uint32_t iterations,
                const std::vector<unsigned char>& pubkey,
                const std::string& address,
                const std::vector<unsigned char>& salt,
                const std::vector<unsigned char>& iv,
                const std::vector<unsigned char>& ciphertext,
                unsigned char out[MAC_SIZE])
{
    CHMAC_SHA256 hmac(key.data(), key.size());
    hmac.Write(reinterpret_cast<const unsigned char*>(KEYFILE_DOMAIN), sizeof(KEYFILE_DOMAIN) - 1);
    AppendU32(hmac, version);
    AppendU32(hmac, iterations);
    AppendField(hmac, pubkey);
    AppendField(hmac, address);
    AppendField(hmac, salt);
    AppendField(hmac, iv);
    AppendField(hmac, ciphertext);
    hmac.Finalize(out);
}

void ComputeLegacyMac(const std::vector<unsigned char>& key,
                      const std::vector<unsigned char>& salt,
                      const std::vector<unsigned char>& iv,
                      const std::vector<unsigned char>& ciphertext,
                      unsigned char out[MAC_SIZE])
{
    // Exact v1.6.5 format: domain || salt || iv || ciphertext, no header.
    CHMAC_SHA256 hmac(key.data(), key.size());
    hmac.Write(reinterpret_cast<const unsigned char*>(KEYFILE_DOMAIN), sizeof(KEYFILE_DOMAIN) - 1);
    hmac.Write(salt.data(), salt.size());
    hmac.Write(iv.data(), iv.size());
    hmac.Write(ciphertext.data(), ciphertext.size());
    hmac.Finalize(out);
}

bool SelfCheck(const std::vector<unsigned char>& pubkey,
               const std::vector<unsigned char>& seckey,
               std::string& error)
{
    static constexpr char message[]{"RCPU-PQ-KEYFILE-SELFCHECK"};
    static constexpr char context[]{"RCPU-PQ-KEYFILE-v2"};
    unsigned char digest[32];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(message), sizeof(message) - 1)
              .Finalize(digest);

    std::vector<unsigned char> signature(MLDSA65_SIGNATURE_SIZE);
    size_t signature_len{0};
    const bool signed_ok = PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
        signature.data(), &signature_len,
        digest, sizeof(digest),
        reinterpret_cast<const unsigned char*>(context), sizeof(context) - 1,
        seckey.data()) == 0 && signature_len == signature.size();
    const bool verified = signed_ok && VerifyMLDSA65(
        Span<const unsigned char>{pubkey.data(), pubkey.size()},
        Span<const unsigned char>{signature.data(), signature.size()},
        Span<const unsigned char>{digest, sizeof(digest)},
        Span<const unsigned char>{reinterpret_cast<const unsigned char*>(context), sizeof(context) - 1});
    memory_cleanse(signature.data(), signature.size());
    if (!verified) {
        error = "PQ key file secret key does not match its public key";
        return false;
    }
    return true;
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

bool ReadFile(const std::string& path, std::string& content, std::string& error)
{
#ifndef _WIN32
    // Inspect the opened inode instead of stat()-ing the path first: a
    // stat()/open() pair is racy (the file could be swapped in between).
    // O_NONBLOCK matters here: open() on a FIFO blocks until a writer appears,
    // so without it the S_ISREG check below would never run. It has no effect
    // on regular files.
    int flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    const int fd = open(path.c_str(), flags);
    if (fd < 0) {
        error = "cannot open PQ key file";
        return false;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        error = "PQ key file is not a regular file";
        return false;
    }
    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        close(fd);
        error = "PQ key file permissions are too open; chmod 600 it before use";
        return false;
    }
    if (st.st_size <= 0 || st.st_size > MAX_KEYFILE_SIZE) {
        close(fd);
        error = "PQ key file has an invalid size";
        return false;
    }
    std::string data(static_cast<size_t>(st.st_size), '\0');
    size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t read_bytes = read(fd, data.data() + offset, data.size() - offset);
        if (read_bytes < 0 && errno == EINTR) continue;
        if (read_bytes <= 0) {
            close(fd);
            error = "cannot read PQ key file";
            return false;
        }
        offset += static_cast<size_t>(read_bytes);
    }
    close(fd);
    content = std::move(data);
    return true;
#else
    if (!util::CheckWindowsPrivateAcl(path, error)) {
        return false;
    }
    // Windows has no fstat() equivalent here, but GetFileAttributes rejects
    // named pipes and other non-disk objects before ifstream could block on
    // them. Regular files are still read through ifstream.
    const DWORD attributes = GetFileAttributesA(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        error = "PQ key file is not a regular file";
        return false;
    }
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
    content.assign((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (!file) {
        error = "cannot read PQ key file";
        return false;
    }
    return true;
#endif
}

bool WriteAll(int fd, const std::string& data)
{
    size_t offset = 0;
    while (offset < data.size()) {
#ifdef _WIN32
        const int written = _write(fd, data.data() + offset, static_cast<unsigned int>(data.size() - offset));
#else
        const ssize_t written = write(fd, data.data() + offset, data.size() - offset);
#endif
        if (written <= 0) return false;
        offset += static_cast<size_t>(written);
    }
    return true;
}

bool WriteAtomic(const std::string& path, const std::string& content, std::string& error)
{
    std::vector<unsigned char> suffix(8);
    GetStrongRandBytes(suffix);
#ifdef _WIN32
    const std::string temp = path + ".tmp." + HexStr(suffix);
    const int fd = _open(temp.c_str(), _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY,
                         _S_IREAD | _S_IWRITE);
    if (fd < 0) {
        error = "cannot create temporary PQ key file";
        return false;
    }
    if (!WriteAll(fd, content) || _commit(fd) != 0) {
        _close(fd);
        _unlink(temp.c_str());
        error = "cannot write PQ key file";
        return false;
    }
    _close(fd);
    if (!util::SetWindowsPrivateAcl(temp, error)) {
        _unlink(temp.c_str());
        return false;
    }
    if (!MoveFileExA(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        _unlink(temp.c_str());
        error = "cannot replace PQ key file";
        return false;
    }
#else
    const std::string temp = path + ".tmp." + HexStr(suffix);
    const int fd = open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        error = "cannot create temporary PQ key file";
        return false;
    }
    if (!WriteAll(fd, content) || fsync(fd) != 0) {
        close(fd);
        unlink(temp.c_str());
        error = "cannot write PQ key file";
        return false;
    }
    close(fd);
    if (rename(temp.c_str(), path.c_str()) != 0) {
        unlink(temp.c_str());
        error = "cannot replace PQ key file";
        return false;
    }
    std::string parent = path;
    const size_t slash = parent.find_last_of('/');
    parent = (slash == std::string::npos) ? "." : parent.substr(0, slash);
    const int dir_fd = open(parent.c_str(), O_RDONLY
#ifdef O_DIRECTORY
        | O_DIRECTORY
#endif
    );
    if (dir_fd >= 0) {
        fsync(dir_fd);
        close(dir_fd);
    }
#endif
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

bool WriteInternal(const std::string& path, const PQKeyFile& key, const SecureString& password,
                   int file_version, uint32_t iterations, std::string& error)
{
    if (file_version != KEYFILE_VERSION && file_version != LEGACY_KEYFILE_VERSION) {
        error = "unsupported PQ key file version";
        return false;
    }
    if (iterations != KDF_ITERATIONS && iterations != LEGACY_KDF_ITERATIONS) {
        error = "unsupported PQ key file iteration count";
        return false;
    }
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
    CleanseGuard derived_guard{derived};
    DeriveKeys(password, salt, iterations, derived);
    std::vector<unsigned char> enc_key(derived.begin(), derived.begin() + 32);
    std::vector<unsigned char> mac_key(derived.begin() + 32, derived.end());
    CleanseGuard enc_guard{enc_key};
    CleanseGuard mac_guard{mac_key};

    std::vector<unsigned char> ciphertext(key.seckey.size() + AES_BLOCKSIZE);
    const AES256CBCEncrypt enc(enc_key.data(), iv.data(), true);
    const int ciphertext_size = enc.Encrypt(key.seckey.data(), static_cast<int>(key.seckey.size()), ciphertext.data());
    if (ciphertext_size <= 0) {
        error = "PQ key encryption failed";
        return false;
    }
    ciphertext.resize(ciphertext_size);

    unsigned char mac[MAC_SIZE];
    if (file_version == LEGACY_KEYFILE_VERSION) {
        ComputeLegacyMac(mac_key, salt, iv, ciphertext, mac);
    } else {
        ComputeMac(mac_key, file_version, iterations, key.pubkey, derived_address,
                   salt, iv, ciphertext, mac);
    }

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("version", file_version);
    obj.pushKV("address", derived_address);
    obj.pushKV("pubkey", HexStr(key.pubkey));
    obj.pushKV("kdf", "pbkdf2-hmac-sha512");
    obj.pushKV("iterations", iterations);
    obj.pushKV("salt", HexStr(salt));
    obj.pushKV("iv", HexStr(iv));
    obj.pushKV("ciphertext", HexStr(ciphertext));
    obj.pushKV("mac", HexStr(Span<const unsigned char>{mac, MAC_SIZE}));

    return WriteAtomic(path, obj.write() + "\n", error);
}

bool WritePQKeyFile(const std::string& path, const PQKeyFile& key, const SecureString& password, std::string& error)
{
    return WriteInternal(path, key, password, KEYFILE_VERSION, KDF_ITERATIONS, error);
}

bool WriteLegacyPQKeyFileForTest(const std::string& path, const PQKeyFile& key, const SecureString& password, std::string& error)
{
    return WriteInternal(path, key, password, LEGACY_KEYFILE_VERSION, LEGACY_KDF_ITERATIONS, error);
}

bool ReadPQKeyFile(const std::string& path, const SecureString& password, PQKeyFile& key, std::string& error)
{
    std::string content;
    if (!ReadFile(path, content, error)) return false;

    UniValue obj;
    if (!obj.read(content) || !obj.isObject()) {
        error = "PQ key file is not valid JSON";
        return false;
    }
    if (!obj.exists("version") || !obj["version"].isNum()) {
        error = "PQ key file is missing version";
        return false;
    }
    const int file_version = obj["version"].getInt<int>();
    if (file_version != KEYFILE_VERSION && file_version != LEGACY_KEYFILE_VERSION) {
        error = "unsupported PQ key file version";
        return false;
    }
    const bool legacy_format = file_version == LEGACY_KEYFILE_VERSION;
    if (!obj.exists("iterations") || !obj["iterations"].isNum()) {
        error = "PQ key file has unsupported KDF parameters";
        return false;
    }
    const int iterations_int = obj["iterations"].getInt<int>();
    if (iterations_int != static_cast<int>(KDF_ITERATIONS) &&
        iterations_int != static_cast<int>(LEGACY_KDF_ITERATIONS)) {
        error = "PQ key file has unsupported KDF parameters";
        return false;
    }
    const uint32_t iterations = static_cast<uint32_t>(iterations_int);
    if (!obj.exists("address") || !obj["address"].isStr()) {
        error = "PQ key file is missing address";
        return false;
    }
    const std::string address = obj["address"].get_str();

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

    std::vector<unsigned char> derived;
    CleanseGuard derived_guard{derived};
    DeriveKeys(password, salt, iterations, derived);
    std::vector<unsigned char> enc_key(derived.begin(), derived.begin() + 32);
    std::vector<unsigned char> mac_key(derived.begin() + 32, derived.end());
    CleanseGuard enc_guard{enc_key};
    CleanseGuard mac_guard{mac_key};

    unsigned char mac[MAC_SIZE];
    if (legacy_format) {
        ComputeLegacyMac(mac_key, salt, iv, ciphertext, mac);
    } else {
        ComputeMac(mac_key, file_version, iterations, pubkey, address,
                   salt, iv, ciphertext, mac);
    }
    const std::vector<unsigned char> computed_mac(mac, mac + MAC_SIZE);
    if (!TimingResistantEqual(stored_mac, computed_mac)) {
        error = "PQ key file password is wrong or the file was modified";
        return false;
    }

    std::vector<unsigned char> plaintext(ciphertext.size() + AES_BLOCKSIZE);
    CleanseGuard plaintext_guard{plaintext};
    const AES256CBCDecrypt dec(enc_key.data(), iv.data(), true);
    const int plaintext_size = dec.Decrypt(ciphertext.data(), static_cast<int>(ciphertext.size()), plaintext.data());
    if (plaintext_size != static_cast<int>(SECRET_KEY_SIZE)) {
        error = "PQ key file secret key has an invalid size";
        return false;
    }
    plaintext.resize(plaintext_size);

    std::string derived_address;
    if (!PQAddressForKey(pubkey, derived_address, error)) return false;
    if (derived_address != address) {
        error = "PQ key file address does not match the public key (wrong network? pass --testnet if the key was created on testnet)";
        return false;
    }
    if (!SelfCheck(pubkey, plaintext, error)) {
        return false;
    }

    key.pubkey = std::move(pubkey);
    key.seckey = std::move(plaintext);
    key.address = derived_address;
    key.legacy_format = legacy_format;
    return true;
}

} // namespace pq
