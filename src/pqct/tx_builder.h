// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_TX_BUILDER_H
#define RCPU_PQCT_TX_BUILDER_H

#include <pqct/address.h>
#include <pqct/transaction.h>
#include <pqct/utxo.h>
#include <support/allocators/secure.h>

#include <string>
#include <vector>

namespace pqct {

/** One owned coin to spend, including the note data recovered by the wallet. */
struct PqctSpendInput {
    PqctOutPoint outpoint{};
    uint32_t sequence{0xFFFFFFFFU};
    PqctCoin coin;
    Goldilocks amount;
    Goldilocks blinding;
    std::vector<unsigned char> public_key; // owner ML-DSA-65 public key
    std::vector<unsigned char, secure_allocator<unsigned char>> secret_key; // owner ML-DSA-65 secret key
};

/** One output: recipient address, amount, blinding, and fresh AEAD nonce. */
struct PqctRecipient {
    PqctAddress address;
    Goldilocks amount;
    Goldilocks blinding;
    std::vector<unsigned char> nonce;
    // v5 exit output: explicit transparent script, public amount, zero
    // blinding. When true, address/nonce/blinding are ignored.
    bool transparent{false};
    std::vector<unsigned char> transparent_script;
};

/**
 * Prototype wallet-side transaction builder. It builds the statement/witness,
 * creates output commitments and notes, proves the STARK, and signs each
 * input. The caller must supply a fresh proof seed, unique output blinds, and
 * unique 12-byte output nonces.
 */
bool BuildPqctTransaction(const std::vector<PqctSpendInput>& inputs,
                          const std::vector<PqctRecipient>& recipients,
                          uint64_t fee,
                          const Hash256& chain_id,
                          uint32_t lock_time,
                          const Hash256& proof_seed,
                          PqctTransaction& tx,
                          std::string* error = nullptr,
                          bool use_v5 = false);

} // namespace pqct

#endif // RCPU_PQCT_TX_BUILDER_H
