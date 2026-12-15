// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/ctransaction_adapter.h>

#include <utility>

namespace pqct {

bool WrapPqctTransaction(const PqctTransaction& inner,
                         CMutableTransaction& tx,
                         std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (!IsPqctTransactionValidShape(inner)) {
        if (error != nullptr) {
            *error = "invalid PQ CT transaction shape";
        }
        return false;
    }
    const std::vector<unsigned char> payload = SerializePqctTransaction(inner);
    if (payload.empty()) {
        if (error != nullptr) {
            *error = "PQ CT transaction serialization failed";
        }
        return false;
    }

    CMutableTransaction result;
    result.nVersion = PQCT_VERSION;
    result.nLockTime = inner.lock_time;
    result.vchPqct = payload;
    tx = std::move(result);
    return true;
}

bool ParsePqctCTransaction(const CTransaction& tx,
                           PqctTransaction& inner,
                           std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (tx.nVersion != PQCT_VERSION) {
        if (error != nullptr) {
            *error = "transaction is not a PQ CT v4 wrapper";
        }
        return false;
    }
    if (!tx.vin.empty() || !tx.vout.empty()) {
        if (error != nullptr) {
            *error = "PQ CT v4 wrapper must not carry legacy inputs or outputs";
        }
        return false;
    }
    if (tx.vchPqct.empty()) {
        if (error != nullptr) {
            *error = "PQ CT v4 wrapper has an empty payload";
        }
        return false;
    }

    PqctTransaction parsed;
    if (!DeserializePqctTransaction(tx.vchPqct.data(), tx.vchPqct.size(), parsed)) {
        if (error != nullptr) {
            *error = "PQ CT v4 payload is malformed";
        }
        return false;
    }
    if (parsed.lock_time != tx.nLockTime) {
        if (error != nullptr) {
            *error = "PQ CT v4 payload and wrapper lock times differ";
        }
        return false;
    }
    if (!IsPqctTransactionValidShape(parsed)) {
        if (error != nullptr) {
            *error = "PQ CT v4 payload has an invalid transaction shape";
        }
        return false;
    }
    inner = std::move(parsed);
    return true;
}

bool ValidatePqctCTransaction(const CTransaction& tx,
                              const Hash256& chain_id,
                              const std::vector<PqctSpentOutput>& spent_outputs,
                              std::string* error)
{
    PqctTransaction inner;
    if (!ParsePqctCTransaction(tx, inner, error)) {
        return false;
    }
    return ValidatePqctTransaction(inner, chain_id, spent_outputs, error);
}

bool ValidateAndApplyPqctCTransaction(const CTransaction& tx,
                                      const Hash256& chain_id,
                                      PqctUtxoSet& utxo,
                                      std::string* error)
{
    PqctTransaction inner;
    if (!ParsePqctCTransaction(tx, inner, error)) {
        return false;
    }
    return utxo.ValidateAndApply(inner, chain_id, error);
}

} // namespace pqct
