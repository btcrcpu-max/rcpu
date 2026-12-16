// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_BLOCK_H
#define RCPU_PQCT_BLOCK_H

#include <pqct/transaction.h>
#include <pqct/utxo.h>

#include <string>
#include <vector>

namespace pqct {

/** Prototype block body: ordered PQ CT transactions, without a block header. */
struct PqctBlock {
    std::vector<PqctTransaction> transactions;
};

/**
 * Validate and apply every transaction in order against a copy of the UTXO
 * set, committing the copy only if the whole block succeeds.
 */
bool ValidateAndApplyBlock(const PqctBlock& block,
                           const Hash256& chain_id,
                           PqctUtxoSet& utxo,
                           std::string* error = nullptr);

} // namespace pqct

#endif // RCPU_PQCT_BLOCK_H
