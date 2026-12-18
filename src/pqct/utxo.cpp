// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/utxo.h>

#include <pqct/tx_validation.h>

#include <utility>
#include <vector>

namespace pqct {

PqctUtxoSet::Key PqctUtxoSet::MakeKey(const PqctOutPoint& outpoint)
{
    return Key{outpoint.txid, outpoint.vout};
}

bool PqctUtxoSet::AddCoin(const PqctOutPoint& outpoint, const PqctCoin& coin)
{
    const Key key = MakeKey(outpoint);
    if (m_coins.find(key) != m_coins.end()) {
        return false;
    }
    m_coins.emplace(key, coin);
    return true;
}

bool PqctUtxoSet::GetCoin(const PqctOutPoint& outpoint, PqctCoin& coin) const
{
    const auto it = m_coins.find(MakeKey(outpoint));
    if (it == m_coins.end()) {
        return false;
    }
    coin = it->second;
    return true;
}

size_t PqctUtxoSet::Size() const
{
    return m_coins.size();
}

bool PqctUtxoSet::ValidateAndApply(const PqctTransaction& tx,
                                   const Hash256& chain_id,
                                   std::string* error,
                                   bool use_v5)
{
    if (error != nullptr) {
        error->clear();
    }
    auto fail = [&](const char* message) {
        if (error != nullptr) {
            *error = message;
        }
        return false;
    };

    std::vector<PqctSpentOutput> spent_outputs;
    spent_outputs.reserve(tx.inputs.size());
    for (const PqctTxInput& input : tx.inputs) {
        PqctCoin coin;
        if (!GetCoin(input.outpoint, coin)) {
            return fail("missing PQ CT UTXO");
        }
        PqctSpentOutput spent;
        spent.outpoint = input.outpoint;
        spent.commitment = coin.commitment;
        spent.script_pubkey = coin.script_pubkey;
        spent_outputs.push_back(std::move(spent));
    }

    if (!ValidatePqctTransaction(tx, chain_id, spent_outputs, error, use_v5)) {
        return false;
    }

    const Hash256 txid = ComputePqctTransactionId(tx);
    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        PqctOutPoint outpoint;
        outpoint.txid = txid;
        outpoint.vout = static_cast<uint32_t>(i);
        if (m_coins.find(MakeKey(outpoint)) != m_coins.end()) {
            return fail("PQ CT output outpoint already exists");
        }
    }

    for (const PqctTxInput& input : tx.inputs) {
        m_coins.erase(MakeKey(input.outpoint));
    }
    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        PqctOutPoint outpoint;
        outpoint.txid = txid;
        outpoint.vout = static_cast<uint32_t>(i);
        PqctCoin coin;
        coin.commitment = tx.outputs[i].commitment;
        coin.script_pubkey = tx.outputs[i].script_pubkey;
        m_coins.emplace(MakeKey(outpoint), std::move(coin));
    }
    return true;
}

} // namespace pqct
