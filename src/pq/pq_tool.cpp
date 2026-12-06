// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

// Minimal ML-DSA-65 utility for PQ migration and testing.
//
// This is not a wallet. It stores key material only in an encrypted key file
// and never accepts a secret key on the command line or prints it to stdout.

#include <chainparams.h>
#include <pq/mldsa65/mldsa65.h>
#include <pq/pq_keyfile.h>
#include <pq/pq_script.h>
#include <script/script.h>
#include <support/cleanse.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <conio.h>
#include <io.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

extern const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;

namespace {

constexpr size_t SECRET_KEY_SIZE{PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES};

void Usage()
{
    std::cerr
        << "usage: rcpu-pq-tool [--testnet] <command> [args]\n"
        << "  genkey --keyfile <path>\n"
        << "  address <pubkey_hex>\n"
        << "  pubkey --keyfile <path>\n"
        << "  check --keyfile <path> --address <pq_address>\n"
        << "  rekey --keyfile <old> --out <new>\n"
        << "  sign --keyfile <path> <digest_hex> [context]\n"
        << "  verify <pubkey_hex> <signature_hex> <digest_hex> [context]\n"
        << "\n"
        << "The key file is encrypted with AES-256-CBC + HMAC-SHA256 and a\n"
        << "PBKDF2-HMAC-SHA512 password. Secrets are never accepted in argv or\n"
        << "printed to stdout.\n";
}

std::vector<unsigned char> ParseHexOrDie(const std::string& hex)
{
    const std::vector<unsigned char> bytes = ParseHex(hex);
    if (bytes.empty() && !hex.empty()) {
        std::cerr << "invalid hex\n";
        std::exit(2);
    }
    return bytes;
}

std::string PQAddress(const std::vector<unsigned char>& pubkey)
{
    std::string address;
    std::string error;
    if (!pq::PQAddressForKey(pubkey, address, error)) {
        std::cerr << error << "\n";
        std::exit(2);
    }
    return address;
}

std::string DefaultContext()
{
    // Never default to the on-chain transaction context. A blind signature
    // over an attacker-chosen digest must not be reusable as a transaction
    // sighash. Transaction signers must pass RCPU-PQ-TX-v1 explicitly.
    return "RCPU-PQ-MESSAGE-v1";
}

void WarnLegacy(const pq::PQKeyFile& key)
{
    if (key.legacy_format) {
        std::cerr << "WARNING: legacy v1.6.5 key file; its header was not authenticated. "
                     "Verify the address against your backup and run `rekey` now.\n";
    }
}

SecureString ReadPassword(const std::string& prompt, bool confirm)
{
    std::cerr << prompt << std::flush;
    SecureString password;
#ifdef _WIN32
    if (!_isatty(_fileno(stdin))) {
        std::getline(std::cin, password);
    } else {
        int ch;
        while ((ch = _getch()) != '\r' && ch != '\n') {
            if (ch == 0 || ch == 0xE0) {
                // Arrow and function keys arrive as a two-byte sequence; drop
                // the second byte so it cannot be appended to the password.
                _getch();
                continue;
            }
            if (ch == 3) { // Ctrl-C
                std::cerr << "\n";
                std::exit(2);
            }
            if (ch == '\b') {
                if (!password.empty()) password.pop_back();
                continue;
            }
            // _getch returns the console code page byte; accept all printable
            // bytes so UTF-8 / legacy code pages are not silently truncated.
            if (ch >= 32 && ch <= 255) password.push_back(static_cast<char>(ch));
        }
    }
#else
    termios oldt{};
    const bool tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &oldt) == 0;
    if (tty) {
        termios newt = oldt;
        newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }
    if (tty) {
        char ch;
        while (std::cin.get(ch)) {
            if (ch == '\n' || ch == '\r') break;
            if (ch == 3) {
                tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
                std::cerr << "\n";
                std::exit(2);
            }
            if (ch == 127 || ch == '\b') {
                if (!password.empty()) password.pop_back();
                continue;
            }
            password.push_back(ch);
        }
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    } else {
        std::getline(std::cin, password);
    }
#endif
    std::cerr << "\n";
    if (confirm) {
        SecureString again = ReadPassword("Confirm password: ", false);
        if (again != password) {
            std::cerr << "passwords do not match\n";
            std::exit(2);
        }
    }
    return password;
}

bool ParseKeyfileOption(int& argi, int argc, char** argv, std::string& path)
{
    if (argi >= argc || std::string(argv[argi]) != "--keyfile") return false;
    ++argi;
    if (argi >= argc) return false;
    path = argv[argi++];
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    bool testnet{false};
    int argi{1};
    if (argi < argc && std::string(argv[argi]) == "--testnet") {
        testnet = true;
        ++argi;
    }
    SelectParams(testnet ? ChainType::RCPUTESTNET : ChainType::RCPUMAIN);
    if (argi >= argc) {
        Usage();
        return 2;
    }

    const std::string command{argv[argi++]};
    if (command == "genkey") {
        std::string keyfile;
        if (!ParseKeyfileOption(argi, argc, argv, keyfile) || argi != argc) {
            Usage();
            return 2;
        }
        // Refuse to replace an existing key file: WritePQKeyFile() renames the
        // new file over the old one, so a typo in --keyfile would silently
        // destroy the only copy of a funded key.
        if (std::filesystem::exists(keyfile)) {
            std::cerr << "refusing to overwrite existing key file: " << keyfile
                      << "\n(move the old file away first; genkey never replaces key material)\n";
            return 1;
        }
        pq::PQKeyFile key;
        key.pubkey.resize(pq::MLDSA65_PUBKEY_SIZE);
        key.seckey.resize(SECRET_KEY_SIZE);
        if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(key.pubkey.data(), key.seckey.data()) != 0) {
            std::cerr << "keypair failed\n";
            return 1;
        }
        std::string error;
        if (!pq::PQAddressForKey(key.pubkey, key.address, error)) {
            std::cerr << error << "\n";
            memory_cleanse(key.seckey.data(), key.seckey.size());
            return 1;
        }
        SecureString password = ReadPassword("Key file password: ", true);
        if (!pq::WritePQKeyFile(keyfile, key, password, error)) {
            memory_cleanse(key.seckey.data(), key.seckey.size());
            std::cerr << error << "\n";
            return 1;
        }
        memory_cleanse(key.seckey.data(), key.seckey.size());
        std::cout << "pubkey=" << HexStr(key.pubkey) << "\n";
        std::cout << "address=" << key.address << "\n";
        std::cout << "keyfile=" << keyfile << "\n";
        return 0;
    }
    if (command == "address") {
        if (argi >= argc) { Usage(); return 2; }
        const std::vector<unsigned char> pubkey = ParseHexOrDie(argv[argi]);
        if (pubkey.size() != pq::MLDSA65_PUBKEY_SIZE) {
            std::cerr << "pubkey must be 1952 bytes\n";
            return 2;
        }
        const CScript script = pq::BuildPQWitnessScript(Span<const unsigned char>{pubkey.data(), pubkey.size()});
        std::cout << "script=" << HexStr(script) << "\n";
        std::cout << "address=" << PQAddress(pubkey) << "\n";
        return 0;
    }
    if (command == "pubkey") {
        std::string keyfile;
        if (!ParseKeyfileOption(argi, argc, argv, keyfile) || argi != argc) {
            Usage();
            return 2;
        }
        SecureString password = ReadPassword("Key file password: ", false);
        pq::PQKeyFile key;
        std::string error;
        const bool ok = pq::ReadPQKeyFile(keyfile, password, key, error);
        if (!ok) {
            std::cerr << error << "\n";
            return 1;
        }
        WarnLegacy(key);
        memory_cleanse(key.seckey.data(), key.seckey.size());
        std::cout << "pubkey=" << HexStr(key.pubkey) << "\n";
        std::cout << "address=" << key.address << "\n";
        return 0;
    }
    if (command == "check") {
        std::string keyfile;
        if (!ParseKeyfileOption(argi, argc, argv, keyfile)) {
            std::cerr << "check requires --keyfile <path>\n";
            Usage();
            return 2;
        }
        if (argi + 1 >= argc || std::string(argv[argi]) != "--address") {
            std::cerr << "check requires --address <pq_address>\n";
            return 2;
        }
        ++argi;
        const std::string expected_address = argv[argi++];
        if (argi != argc) { Usage(); return 2; }

        SecureString password = ReadPassword("Key file password: ", false);
        pq::PQKeyFile key;
        std::string error;
        if (!pq::ReadPQKeyFile(keyfile, password, key, error)) {
            std::cerr << error << "\n";
            return 1;
        }
        WarnLegacy(key);
        memory_cleanse(key.seckey.data(), key.seckey.size());
        if (key.address != expected_address) {
            std::cerr << "address does not match the key file\n";
            return 1;
        }
        std::cout << "match\n";
        return 0;
    }
    if (command == "rekey") {
        std::string keyfile;
        if (!ParseKeyfileOption(argi, argc, argv, keyfile)) {
            std::cerr << "rekey requires --keyfile <path>\n";
            Usage();
            return 2;
        }
        if (argi + 1 >= argc || std::string(argv[argi]) != "--out") {
            std::cerr << "rekey requires --out <new_keyfile>\n";
            return 2;
        }
        ++argi;
        const std::string out_path = argv[argi++];
        if (argi != argc) { Usage(); return 2; }
        if (std::filesystem::exists(out_path)) {
            std::cerr << "refusing to overwrite existing key file: " << out_path << "\n";
            return 1;
        }

        SecureString password = ReadPassword("Current key file password: ", false);
        pq::PQKeyFile key;
        std::string error;
        if (!pq::ReadPQKeyFile(keyfile, password, key, error)) {
            std::cerr << error << "\n";
            return 1;
        }
        WarnLegacy(key);
        SecureString new_password = ReadPassword("New key file password: ", true);
        if (!pq::WritePQKeyFile(out_path, key, new_password, error)) {
            memory_cleanse(key.seckey.data(), key.seckey.size());
            std::cerr << error << "\n";
            return 1;
        }
        memory_cleanse(key.seckey.data(), key.seckey.size());
        std::cout << "rekeyed=" << out_path << "\n";
        return 0;
    }
    if (command == "sign") {
        std::string keyfile;
        if (!ParseKeyfileOption(argi, argc, argv, keyfile)) {
            std::cerr << "sign requires --keyfile <path>\n";
            Usage();
            return 2;
        }
        if (argi >= argc) { Usage(); return 2; }
        const std::vector<unsigned char> digest = ParseHexOrDie(argv[argi++]);
        if (digest.size() != 32) {
            std::cerr << "digest must be 32 bytes\n";
            return 2;
        }
        const bool explicit_context = argi < argc;
        const std::string context = explicit_context ? argv[argi++] : DefaultContext();
        if (argi != argc) { Usage(); return 2; }
        if (!explicit_context) {
            std::cerr << "note: using RCPU-PQ-MESSAGE-v1; pass RCPU-PQ-TX-v1 explicitly to sign a transaction sighash\n";
        }

        SecureString password = ReadPassword("Key file password: ", false);
        pq::PQKeyFile key;
        std::string error;
        const bool read_ok = pq::ReadPQKeyFile(keyfile, password, key, error);
        if (!read_ok) {
            std::cerr << error << "\n";
            return 1;
        }
        WarnLegacy(key);

        std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
        size_t signature_len{0};
        const bool signed_ok = PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
            signature.data(), &signature_len,
            digest.data(), digest.size(),
            reinterpret_cast<const unsigned char*>(context.data()), context.size(),
            key.seckey.data()) == 0 && signature_len == signature.size();
        memory_cleanse(key.seckey.data(), key.seckey.size());
        if (!signed_ok) {
            std::cerr << "sign failed\n";
            return 1;
        }
        std::cout << HexStr(signature) << "\n";
        return 0;
    }
    if (command == "verify") {
        if (argi + 2 >= argc) { Usage(); return 2; }
        const std::vector<unsigned char> pubkey = ParseHexOrDie(argv[argi++]);
        const std::vector<unsigned char> signature = ParseHexOrDie(argv[argi++]);
        const std::vector<unsigned char> digest = ParseHexOrDie(argv[argi++]);
        const std::string context = argi < argc ? argv[argi] : DefaultContext();
        const bool ok = pq::VerifyMLDSA65(
            Span<const unsigned char>{pubkey.data(), pubkey.size()},
            Span<const unsigned char>{signature.data(), signature.size()},
            Span<const unsigned char>{digest.data(), digest.size()},
            Span<const unsigned char>{reinterpret_cast<const unsigned char*>(context.data()), context.size()});
        std::cout << (ok ? "true" : "false") << "\n";
        return ok ? 0 : 1;
    }

    Usage();
    return 2;
}
