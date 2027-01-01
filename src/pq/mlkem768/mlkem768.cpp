// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mlkem768/mlkem768.h>

extern "C" {
#include <pq/mlkem768/api.h>
}

namespace pq {

bool MLKEM768KeyPair(std::vector<unsigned char>& public_key,
                     std::vector<unsigned char>& secret_key)
{
    public_key.assign(MLKEM768_PUBKEY_SIZE, 0);
    secret_key.assign(MLKEM768_SECRETKEY_SIZE, 0);
    return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(
               public_key.data(), secret_key.data()) == 0;
}

bool MLKEM768KeyPairFromSeed(std::vector<unsigned char>& public_key,
                             std::vector<unsigned char>& secret_key,
                             Span<const unsigned char> seed)
{
    if (seed.size() != MLKEM768_SEED_SIZE) return false;
    public_key.assign(MLKEM768_PUBKEY_SIZE, 0);
    secret_key.assign(MLKEM768_SECRETKEY_SIZE, 0);
    return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(
               public_key.data(), secret_key.data(), seed.data()) == 0;
}

bool MLKEM768Encapsulate(Span<const unsigned char> public_key,
                         std::vector<unsigned char>& ciphertext,
                         std::vector<unsigned char>& shared_secret)
{
    if (public_key.size() != MLKEM768_PUBKEY_SIZE) {
        return false;
    }
    ciphertext.assign(MLKEM768_CIPHERTEXT_SIZE, 0);
    shared_secret.assign(MLKEM768_SHARED_SECRET_SIZE, 0);
    return PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(
               ciphertext.data(), shared_secret.data(), public_key.data()) == 0;
}

bool MLKEM768Decapsulate(Span<const unsigned char> ciphertext,
                         Span<const unsigned char> secret_key,
                         std::vector<unsigned char>& shared_secret)
{
    if (ciphertext.size() != MLKEM768_CIPHERTEXT_SIZE ||
        secret_key.size() != MLKEM768_SECRETKEY_SIZE) {
        return false;
    }
    shared_secret.assign(MLKEM768_SHARED_SECRET_SIZE, 0);
    return PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(
               shared_secret.data(), ciphertext.data(), secret_key.data()) == 0;
}

} // namespace pq
