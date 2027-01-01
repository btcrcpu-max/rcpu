// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mldsa65/mldsa65.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

namespace pq {

bool MLDSA65KeyPairFromSeed(std::vector<unsigned char>& pubkey,
                            std::vector<unsigned char>& seckey,
                            Span<const unsigned char> seed)
{
    if (seed.size() != MLDSA65_SEED_SIZE) return false;
    pubkey.assign(MLDSA65_PUBKEY_SIZE, 0);
    seckey.assign(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES, 0);
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair_derand(
               pubkey.data(), seckey.data(), seed.data()) == 0;
}

bool VerifyMLDSA65(Span<const unsigned char> pubkey,
                   Span<const unsigned char> signature,
                   Span<const unsigned char> message,
                   Span<const unsigned char> context)
{
    if (pubkey.size() != MLDSA65_PUBKEY_SIZE ||
        signature.size() != MLDSA65_SIGNATURE_SIZE ||
        context.size() > MLDSA65_CONTEXT_MAX) {
        return false;
    }
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify_ctx(
               signature.data(), signature.size(),
               message.data(), message.size(),
               context.data(), context.size(),
               pubkey.data()) == 0;
}

} // namespace pq
