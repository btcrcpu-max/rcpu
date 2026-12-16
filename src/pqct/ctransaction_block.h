// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_CTRANSACTION_BLOCK_H
#define RCPU_PQCT_CTRANSACTION_BLOCK_H

#include <pqct/utxo.h>
#include <primitives/transaction.h>

#include <string>
#include <vector>

namespace pqct {

/**
 * Validate and apply an ordered set of CTransaction v4 wrappers atomically.
 * This is the transaction-set analogue of the standalone block body; it does
 * not handle coinbase, block headers, rewards, or chain selection.
 */
bool ValidateAndApplyPqctCTransactionSet(const std::vector<CTransaction>& transactions,
                                         const Hash256& chain_id,
                                         PqctUtxoSet& utxo,
                                         std::string* error = nullptr);

} // namespace pqct

#endif // RCPU_PQCT_CTRANSACTION_BLOCK_H
