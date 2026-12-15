// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/wallet_key.h>

#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

namespace pqct {

bool GeneratePqctWalletKey(PqctWalletKey& key)
{
    key = PqctWalletKey{};
    key.spend_public_key.assign(pq::MLDSA65_PUBKEY_SIZE, 0);
    key.spend_secret_key.assign(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES, 0);
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(
            key.spend_public_key.data(), key.spend_secret_key.data()) != 0) {
        return false;
    }
    if (!GeneratePqctNoteKey(key.note_key)) {
        return false;
    }
    if (!MakePqctAddress(
            Span<const unsigned char>{key.spend_public_key.data(),
                                      key.spend_public_key.size()},
            Span<const unsigned char>{key.note_key.public_key.data(),
                                      key.note_key.public_key.size()},
            key.address)) {
        return false;
    }
    return IsValidPqctWalletKey(key);
}

bool IsValidPqctWalletKey(const PqctWalletKey& key)
{
    if (key.spend_public_key.size() != pq::MLDSA65_PUBKEY_SIZE ||
        key.spend_secret_key.size() != PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES ||
        !IsValidPqctNoteKey(key.note_key) || !IsValidPqctAddress(key.address)) {
        return false;
    }
    Hash256 spend_hash;
    if (!HashPqctSpendKey(
            Span<const unsigned char>{key.spend_public_key.data(),
                                      key.spend_public_key.size()},
            spend_hash) ||
        spend_hash != key.address.spend_key_hash) {
        return false;
    }
    return key.address.note_public_key == key.note_key.public_key;
}

} // namespace pqct
