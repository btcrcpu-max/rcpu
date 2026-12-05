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
#include <functional>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <conio.h>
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
    return "RCPU-PQ-TX-v1";
}

std::string ReadPassword(const std::string& prompt, bool confirm)
{
    std::cerr << prompt << std::flush;
    std::string password;
#ifdef _WIN32
    int ch;
    while ((ch = _getch()) != '\r' && ch != '\n') {
        if (ch == 3) { // Ctrl-C
            std::cerr << "\n";
            std::exit(2);
        }
        if (ch == '\b') {
            if (!password.empty()) password.pop_back();
            continue;
        }
        if (ch >= 32 && ch < 127) password.push_back(static_cast<char>(ch));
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
        std::string again = ReadPassword("Confirm password: ", false);
        if (again != password) {
            memory_cleanse(password.data(), password.size());
            memory_cleanse(again.data(), again.size());
            std::cerr << "passwords do not match\n";
            std::exit(2);
        }
        memory_cleanse(again.data(), again.size());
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
        std::string password = ReadPassword("Key file password: ", true);
        if (!pq::WritePQKeyFile(keyfile, key, password, error)) {
            memory_cleanse(password.data(), password.size());
            memory_cleanse(key.seckey.data(), key.seckey.size());
            std::cerr << error << "\n";
            return 1;
        }
        memory_cleanse(password.data(), password.size());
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
        std::string password = ReadPassword("Key file password: ", false);
        pq::PQKeyFile key;
        std::string error;
        const bool ok = pq::ReadPQKeyFile(keyfile, password, key, error);
        memory_cleanse(password.data(), password.size());
        if (!ok) {
            std::cerr << error << "\n";
            return 1;
        }
        memory_cleanse(key.seckey.data(), key.seckey.size());
        std::cout << "pubkey=" << HexStr(key.pubkey) << "\n";
        std::cout << "address=" << key.address << "\n";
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
        const std::string context = argi < argc ? argv[argi++] : DefaultContext();
        if (argi != argc) { Usage(); return 2; }

        std::string password = ReadPassword("Key file password: ", false);
        pq::PQKeyFile key;
        std::string error;
        const bool read_ok = pq::ReadPQKeyFile(keyfile, password, key, error);
        memory_cleanse(password.data(), password.size());
        if (!read_ok) {
            std::cerr << error << "\n";
            return 1;
        }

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
