// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_UTXO_H
#define RCPU_PQCT_UTXO_H

#include <pqct/commitment.h>
#include <pqct/transaction.h>

#include <cstddef>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace pqct {

struct PqctCoin {
    Commitment commitment{};
    std::vector<unsigned char> script_pubkey;
};

/**
 * Prototype in-memory UTXO set for PQ CT. It resolves spent outputs, calls the
 * standalone transaction validator, and applies a validated transaction
 * atomically.
 */
class PqctUtxoSet
{
public:
    bool AddCoin(const PqctOutPoint& outpoint, const PqctCoin& coin);
    bool GetCoin(const PqctOutPoint& outpoint, PqctCoin& coin) const;
    size_t Size() const;

    /**
     * Validate the transaction against the current set and then remove its
     * inputs and add its outputs. Nothing is changed on failure.
     */
    bool ValidateAndApply(const PqctTransaction& tx,
                          const Hash256& chain_id,
                          std::string* error = nullptr,
                          bool use_v5 = false);

private:
    using Key = std::pair<Hash256, uint32_t>;
    static Key MakeKey(const PqctOutPoint& outpoint);
    std::map<Key, PqctCoin> m_coins;
};

} // namespace pqct

#endif // RCPU_PQCT_UTXO_H
