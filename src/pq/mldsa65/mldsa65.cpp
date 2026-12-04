// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mldsa65/mldsa65.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

namespace pq {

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
