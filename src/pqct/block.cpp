// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/block.h>

#include <string>
#include <utility>

namespace pqct {

bool ValidateAndApplyBlock(const PqctBlock& block,
                           const Hash256& chain_id,
                           PqctUtxoSet& utxo,
                           std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }

    PqctUtxoSet working = utxo;
    for (size_t i = 0; i < block.transactions.size(); ++i) {
        std::string tx_error;
        if (!working.ValidateAndApply(block.transactions[i], chain_id, &tx_error)) {
            if (error != nullptr) {
                *error = "transaction " + std::to_string(i) + ": " + tx_error;
            }
            return false;
        }
    }
    utxo = std::move(working);
    return true;
}

} // namespace pqct
