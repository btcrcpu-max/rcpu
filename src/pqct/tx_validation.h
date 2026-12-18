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
    std::vector<unsigned char> script_pubkey;
};

/**
 * Standalone validation for a prototype v4 PQ CT transaction.
 *
 * This checks transaction shape, outpoint/UTXO correspondence, duplicate
 * inputs, output and spent-output script formats, the input public-key hash
 * against the spent-output script, statement/context consistency, the STARK
 * proof, and every ML-DSA input signature. It does not yet resolve scripts
 * from a UTXO set, validate note ciphertexts, or integrate into
 * CTransaction/consensus.
 */
bool ValidatePqctTransaction(const PqctTransaction& tx,
                             const Hash256& chain_id,
                             const std::vector<PqctSpentOutput>& spent_outputs,
                             std::string* error = nullptr,
                             bool use_v5 = false);

} // namespace pqct

#endif // RCPU_PQCT_TX_VALIDATION_H
