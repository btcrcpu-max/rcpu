// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

// Minimal ML-DSA-65 utility for PQ migration and testing.
//
// This is not a wallet. It deliberately writes/reads key material as hex on
// the command line only for controlled migration and test environments.

#include <addresstype.h>
#include <chainparams.h>
#include <crypto/sha256.h>
#include <key_io.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <pq/mldsa65/mldsa65.h>
#include <pq/pq_script.h>
#include <script/script.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

extern const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;

namespace {

void Usage()
{
    std::cerr
        << "usage: rcpu-pq-tool [--testnet] <command> [args]\n"
        << "  genkey\n"
        << "  address <pubkey_hex>\n"
        << "  sign <seckey_hex> <digest_hex> [context]\n"
        << "  verify <pubkey_hex> <signature_hex> <digest_hex> [context]\n";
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
    const CScript script = pq::BuildPQWitnessScript(Span<const unsigned char>{pubkey.data(), pubkey.size()});
    if (script.empty()) {
        return {};
    }
    uint256 script_hash;
    CSHA256().Write(script.data(), script.size()).Finalize(script_hash.begin());
    return EncodeDestination(WitnessV0ScriptHash(script_hash));
}

std::string DefaultContext()
{
    return "RCPU-PQ-TX-v1";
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
        std::vector<unsigned char> pubkey(pq::MLDSA65_PUBKEY_SIZE);
        std::vector<unsigned char> seckey(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
        if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pubkey.data(), seckey.data()) != 0) {
            std::cerr << "keypair failed\n";
            return 1;
        }
        std::cout << "pubkey=" << HexStr(pubkey) << "\n";
        std::cout << "seckey=" << HexStr(seckey) << "\n";
        std::cout << "address=" << PQAddress(pubkey) << "\n";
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
    if (command == "sign") {
        if (argi + 1 >= argc) { Usage(); return 2; }
        const std::vector<unsigned char> seckey = ParseHexOrDie(argv[argi++]);
        const std::vector<unsigned char> digest = ParseHexOrDie(argv[argi++]);
        if (seckey.size() != PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES || digest.size() != 32) {
            std::cerr << "seckey must be 4032 bytes and digest 32 bytes\n";
            return 2;
        }
        const std::string context = argi < argc ? argv[argi] : DefaultContext();
        std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
        size_t signature_len{0};
        if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
                signature.data(), &signature_len,
                digest.data(), digest.size(),
                reinterpret_cast<const unsigned char*>(context.data()), context.size(),
                seckey.data()) != 0 ||
            signature_len != signature.size()) {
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
