// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_WALLET_KEY_H
#define RCPU_PQCT_WALLET_KEY_H

#include <pqct/address.h>
#include <pqct/note_key.h>

#include <cstddef>
#include <vector>

namespace pqct {

/**
 * Prototype in-memory wallet key bundle: ML-DSA spending key, ML-KEM note key,
 * and the derived v2 receive address. Persistence and wallet integration are
 * not implemented.
 */
struct PqctWalletKey {
    std::vector<unsigned char> spend_public_key;  // ML-DSA-65
    std::vector<unsigned char> spend_secret_key;  // ML-DSA-65
    PqctNoteKey note_key;                         // ML-KEM-768
    PqctAddress address;                          // v2 receive address
};

bool GeneratePqctWalletKey(PqctWalletKey& key);
bool IsValidPqctWalletKey(const PqctWalletKey& key);

} // namespace pqct

#endif // RCPU_PQCT_WALLET_KEY_H
