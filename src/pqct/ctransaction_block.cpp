// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/ctransaction_block.h>

#include <pqct/ctransaction_adapter.h>

#include <utility>

namespace pqct {

bool ValidateAndApplyPqctCTransactionSet(const std::vector<CTransaction>& transactions,
                                         const Hash256& chain_id,
                                         PqctUtxoSet& utxo,
                                         std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    PqctUtxoSet working = utxo;
    for (const CTransaction& tx : transactions) {
        if (!ValidateAndApplyPqctCTransaction(tx, chain_id, working, error)) {
            return false;
        }
    }
    utxo = std::move(working);
    return true;
}

} // namespace pqct
