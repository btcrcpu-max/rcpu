// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/wallet_key_file.h>

#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <support/cleanse.h>

#include <atomic>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fstream>
#include <random>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#include <sddl.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace pqct {
namespace {

static constexpr unsigned char WALLET_KEY_FILE_MAGIC[8] = {
    'P', 'Q', 'C', 'T', 'W', 'K', 'F', 'L'};
static constexpr unsigned char WALLET_KEY_FILE_VERSION{1};
static constexpr unsigned char WALLET_KEY_FILE_KDF_PBKDF2_SHA512{1};
static constexpr size_t WALLET_KEY_FILE_HEADER_SIZE{
    sizeof(WALLET_KEY_FILE_MAGIC) + 1 + 1 + 4 + PQCT_WALLET_KEY_FILE_SALT_SIZE};
static constexpr size_t WALLET_KEY_SEALED_SIZE{10903};
static constexpr size_t WALLET_KEY_FILE_SIZE{
    WALLET_KEY_FILE_HEADER_SIZE + WALLET_KEY_SEALED_SIZE};

void SetError(std::string* error, const char* message)
{
    if (error != nullptr) {
        *error = message;
    }
}

bool DeriveFileKey(Span<const unsigned char> password,
                   const unsigned char* salt,
                   uint32_t iterations,
                   std::array<unsigned char, 32>& key)
{
    if (password.empty() || iterations == 0) {
        return false;
    }
    unsigned char u[CHMAC_SHA512::OUTPUT_SIZE];
    unsigned char t[CHMAC_SHA512::OUTPUT_SIZE];
    static constexpr unsigned char block_be[4] = {0x00, 0x00, 0x00, 0x01};
    {
        CHMAC_SHA512 hmac(password.data(), password.size());
        hmac.Write(salt, PQCT_WALLET_KEY_FILE_SALT_SIZE);
        hmac.Write(block_be, sizeof(block_be));
        hmac.Finalize(u);
    }
    std::memcpy(t, u, sizeof(t));
    for (uint32_t i = 1; i < iterations; ++i) {
        CHMAC_SHA512 hmac(password.data(), password.size());
        hmac.Write(u, sizeof(u));
        hmac.Finalize(u);
        for (size_t j = 0; j < sizeof(t); ++j) {
            t[j] ^= u[j];
        }
    }
    std::memcpy(key.data(), t, key.size());
    memory_cleanse(u, sizeof(u));
    memory_cleanse(t, sizeof(t));
    return true;
}

#ifdef _WIN32
bool CheckWindowsPrivateAcl(const std::string& path, std::string& error)
{
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD status = GetNamedSecurityInfoA(
        path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, &dacl, nullptr, &descriptor);
    if (status != ERROR_SUCCESS || dacl == nullptr) {
        if (descriptor != nullptr) LocalFree(descriptor);
        error = "cannot read PQ CT wallet key file ACL";
        return false;
    }

    bool private_ok = true;
    ACL_SIZE_INFORMATION acl_info{};
    if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
        private_ok = false;
    } else {
        for (DWORD i = 0; i < acl_info.AceCount && private_ok; ++i) {
            void* raw_ace = nullptr;
            if (!GetAce(dacl, i, &raw_ace)) {
                private_ok = false;
                break;
            }
            const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE &&
                header->AceType != ACCESS_ALLOWED_OBJECT_ACE_TYPE) {
                continue;
            }
            PSID sid = nullptr;
            if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                sid = reinterpret_cast<PSID>(
                    &static_cast<ACCESS_ALLOWED_ACE*>(raw_ace)->SidStart);
            } else {
                sid = reinterpret_cast<PSID>(
                    reinterpret_cast<unsigned char*>(raw_ace) +
                    offsetof(ACCESS_ALLOWED_OBJECT_ACE, SidStart));
            }
            LPSTR sid_text = nullptr;
            if (sid == nullptr || !ConvertSidToStringSidA(sid, &sid_text)) {
                private_ok = false;
                break;
            }
            const std::string sid_string(sid_text);
            LocalFree(sid_text);
            if (sid_string == "S-1-1-0" ||   // Everyone
                sid_string == "S-1-5-32-545" || // BUILTIN\Users
                sid_string == "S-1-5-11" ||  // Authenticated Users
                sid_string == "S-1-5-4") {   // INTERACTIVE
                private_ok = false;
            }
        }
    }
    LocalFree(descriptor);
    if (!private_ok) {
        error = "PQ CT wallet key file ACL is too open; restrict it to the owning user";
        return false;
    }
    return true;
}
#endif

bool ReadFile(const std::string& path,
              std::vector<unsigned char>& content,
              std::string& error)
{
#ifndef _WIN32
    int flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    const int fd = open(path.c_str(), flags);
    if (fd < 0) {
        error = "cannot open PQ CT wallet key file";
        return false;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        error = "PQ CT wallet key file is not a regular file";
        return false;
    }
    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        close(fd);
        error = "PQ CT wallet key file permissions are too open; chmod 600 it before use";
        return false;
    }
    if (st.st_size <= 0 || static_cast<size_t>(st.st_size) > WALLET_KEY_FILE_SIZE) {
        close(fd);
        error = "PQ CT wallet key file has an invalid size";
        return false;
    }
    content.assign(static_cast<size_t>(st.st_size), 0);
    size_t offset = 0;
    while (offset < content.size()) {
        const ssize_t read_bytes =
            read(fd, content.data() + offset, content.size() - offset);
        if (read_bytes < 0 && errno == EINTR) continue;
        if (read_bytes <= 0) {
            close(fd);
            error = "cannot read PQ CT wallet key file";
            return false;
        }
        offset += static_cast<size_t>(read_bytes);
    }
    close(fd);
    return true;
#else
    if (!CheckWindowsPrivateAcl(path, error)) {
        return false;
    }
    const DWORD attributes = GetFileAttributesA(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        error = "PQ CT wallet key file is not a regular file";
        return false;
    }
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        error = "cannot open PQ CT wallet key file";
        return false;
    }
    file.seekg(0, std::ios::end);
    const std::streamoff size = file.tellg();
    if (size <= 0 || static_cast<size_t>(size) > WALLET_KEY_FILE_SIZE) {
        error = "PQ CT wallet key file has an invalid size";
        return false;
    }
    content.assign(static_cast<size_t>(size), 0);
    file.seekg(0, std::ios::beg);
    file.read(reinterpret_cast<char*>(content.data()), size);
    if (!file) {
        error = "cannot read PQ CT wallet key file";
        return false;
    }
    return true;
#endif
}

bool WriteAll(int fd, const std::vector<unsigned char>& data)
{
    size_t offset = 0;
    while (offset < data.size()) {
#ifdef _WIN32
        const int written = _write(
            fd, data.data() + offset, static_cast<unsigned int>(data.size() - offset));
#else
        const ssize_t written =
            write(fd, data.data() + offset, data.size() - offset);
#endif
        if (written <= 0) return false;
        offset += static_cast<size_t>(written);
    }
    return true;
}

std::string TempSuffix()
{
    static std::atomic<uint64_t> counter{0};
    std::random_device random;
    const uint64_t high = static_cast<uint64_t>(random());
    const uint64_t low = static_cast<uint64_t>(random());
    return std::to_string((high << 32) ^ low) + "." +
           std::to_string(counter.fetch_add(1));
}

bool WriteAtomic(const std::string& path,
                 const std::vector<unsigned char>& content,
                 std::string& error)
{
    const std::string temp = path + ".tmp." + TempSuffix();
#ifdef _WIN32
    const int fd = _open(temp.c_str(),
                         _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY,
                         _S_IREAD | _S_IWRITE);
    if (fd < 0) {
        error = "cannot create temporary PQ CT wallet key file";
        return false;
    }
    if (!WriteAll(fd, content) || _commit(fd) != 0) {
        _close(fd);
        _unlink(temp.c_str());
        error = "cannot write PQ CT wallet key file";
        return false;
    }
    _close(fd);
    if (!MoveFileExA(temp.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        _unlink(temp.c_str());
        error = "cannot replace PQ CT wallet key file";
        return false;
    }
#else
    const int fd = open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        error = "cannot create temporary PQ CT wallet key file";
        return false;
    }
    if (!WriteAll(fd, content) || fsync(fd) != 0) {
        close(fd);
        unlink(temp.c_str());
        error = "cannot write PQ CT wallet key file";
        return false;
    }
    close(fd);
    if (rename(temp.c_str(), path.c_str()) != 0) {
        unlink(temp.c_str());
        error = "cannot replace PQ CT wallet key file";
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

bool EncryptPqctWalletKeyFile(const PqctWalletKey& key,
                              Span<const unsigned char> password,
                              Span<const unsigned char> salt,
                              Span<const unsigned char> nonce,
                              std::vector<unsigned char>& out,
                              std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (password.empty()) {
        SetError(error, "PQ CT wallet key file password must not be empty");
        return false;
    }
    if (salt.size() != PQCT_WALLET_KEY_FILE_SALT_SIZE) {
        SetError(error, "PQ CT wallet key file salt must be 16 bytes");
        return false;
    }
    if (nonce.size() != PQCT_WALLET_KEY_FILE_NONCE_SIZE) {
        SetError(error, "PQ CT wallet key file nonce must be 12 bytes");
        return false;
    }

    std::array<unsigned char, 32> file_key{};
    if (!DeriveFileKey(password, salt.data(), PQCT_WALLET_KEY_FILE_ITERATIONS,
                       file_key)) {
        SetError(error, "PQ CT wallet key derivation failed");
        return false;
    }
    std::vector<unsigned char> sealed;
    const bool sealed_ok = SealPqctWalletKey(key, file_key, nonce, sealed, error);
    memory_cleanse(file_key.data(), file_key.size());
    if (!sealed_ok) {
        return false;
    }
    if (sealed.size() != WALLET_KEY_SEALED_SIZE) {
        SetError(error, "sealed PQ CT wallet key produced the wrong size");
        return false;
    }

    std::vector<unsigned char> encoded;
    encoded.reserve(WALLET_KEY_FILE_SIZE);
    encoded.insert(encoded.end(), WALLET_KEY_FILE_MAGIC,
                   WALLET_KEY_FILE_MAGIC + sizeof(WALLET_KEY_FILE_MAGIC));
    encoded.push_back(WALLET_KEY_FILE_VERSION);
    encoded.push_back(WALLET_KEY_FILE_KDF_PBKDF2_SHA512);
    unsigned char iterations[4];
    WriteLE32(iterations, PQCT_WALLET_KEY_FILE_ITERATIONS);
    encoded.insert(encoded.end(), iterations, iterations + sizeof(iterations));
    encoded.insert(encoded.end(), salt.begin(), salt.end());
    encoded.insert(encoded.end(), sealed.begin(), sealed.end());
    if (encoded.size() != WALLET_KEY_FILE_SIZE) {
        SetError(error, "PQ CT wallet key file serialization produced the wrong size");
        return false;
    }
    out = std::move(encoded);
    return true;
}

bool DecryptPqctWalletKeyFile(Span<const unsigned char> data,
                              Span<const unsigned char> password,
                              PqctWalletKey& key,
                              std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (password.empty()) {
        SetError(error, "PQ CT wallet key file password must not be empty");
        return false;
    }
    if (data.size() != WALLET_KEY_FILE_SIZE) {
        SetError(error, "PQ CT wallet key file has the wrong size");
        return false;
    }
    if (std::memcmp(data.data(), WALLET_KEY_FILE_MAGIC,
                    sizeof(WALLET_KEY_FILE_MAGIC)) != 0) {
        SetError(error, "PQ CT wallet key file has the wrong magic");
        return false;
    }
    if (data[sizeof(WALLET_KEY_FILE_MAGIC)] != WALLET_KEY_FILE_VERSION) {
        SetError(error, "unsupported PQ CT wallet key file version");
        return false;
    }
    if (data[sizeof(WALLET_KEY_FILE_MAGIC) + 1] !=
        WALLET_KEY_FILE_KDF_PBKDF2_SHA512) {
        SetError(error, "unsupported PQ CT wallet key file KDF");
        return false;
    }
    const unsigned char* header_iterations = data.data() + sizeof(WALLET_KEY_FILE_MAGIC) + 2;
    const uint32_t iterations = ReadLE32(header_iterations);
    if (iterations != PQCT_WALLET_KEY_FILE_ITERATIONS &&
        iterations != PQCT_WALLET_KEY_FILE_LEGACY_ITERATIONS) {
        SetError(error, "unsupported PQ CT wallet key file iteration count");
        return false;
    }
    const unsigned char* salt = data.data() + sizeof(WALLET_KEY_FILE_MAGIC) + 6;

    std::array<unsigned char, 32> file_key{};
    if (!DeriveFileKey(password, salt, iterations, file_key)) {
        SetError(error, "PQ CT wallet key derivation failed");
        return false;
    }
    PqctWalletKey parsed;
    const bool opened = OpenPqctWalletKey(
        Span<const unsigned char>{data.data() + WALLET_KEY_FILE_HEADER_SIZE,
                                  WALLET_KEY_SEALED_SIZE},
        file_key, parsed, error);
    memory_cleanse(file_key.data(), file_key.size());
    if (!opened) {
        return false;
    }
    key = std::move(parsed);
    return true;
}

bool WritePqctWalletKeyFile(const std::string& path,
                            const PqctWalletKey& key,
                            Span<const unsigned char> password,
                            Span<const unsigned char> salt,
                            Span<const unsigned char> nonce,
                            std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    std::vector<unsigned char> body;
    if (!EncryptPqctWalletKeyFile(key, password, salt, nonce, body, error)) {
        return false;
    }
    std::string local_error;
    std::string& write_error = (error != nullptr) ? *error : local_error;
    return WriteAtomic(path, body, write_error);
}

bool ReadPqctWalletKeyFile(const std::string& path,
                           Span<const unsigned char> password,
                           PqctWalletKey& key,
                           std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    std::vector<unsigned char> body;
    std::string local_error;
    std::string& read_error = (error != nullptr) ? *error : local_error;
    if (!ReadFile(path, body, read_error)) {
        return false;
    }
    return DecryptPqctWalletKeyFile(
        Span<const unsigned char>{body.data(), body.size()}, password, key, error);
}

} // namespace pqct
