// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_TX_VALIDATION_H
#define RCPU_PQCT_TX_VALIDATION_H

#include <pqct/commitment.h>
#include <pqct/merkle.h>
#include <pqct/transaction.h>

#include <string>
#include <vector>

namespace pqct {

/** The UTXO data needed to spend one PQ CT input. */
struct PqctSpentOutput {
    PqctOutPoint outpoint{};
    Commitment commitment{};
    std::vector<unsigned char> public_key; // prototype: direct ML-DSA public key
};

/**
 * Standalone validation for a prototype v4 PQ CT transaction.
 *
 * This checks transaction shape, outpoint/UTXO correspondence, duplicate
 * inputs, statement/context consistency, the STARK proof, and every ML-DSA
 * input signature. It does not yet resolve scripts from the UTXO set, check
 * that the public key is committed by the input script, validate note
 * ciphertexts, or integrate into CTransaction/consensus.
 */
bool ValidatePqctTransaction(const PqctTransaction& tx,
                             const Hash256& chain_id,
                             const std::vector<PqctSpentOutput>& spent_outputs,
                             std::string* error = nullptr);

} // namespace pqct

#endif // RCPU_PQCT_TX_VALIDATION_H
