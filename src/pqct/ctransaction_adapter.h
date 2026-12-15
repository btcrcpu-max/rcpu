// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_CTRANSACTION_ADAPTER_H
#define RCPU_PQCT_CTRANSACTION_ADAPTER_H

#include <pqct/transaction.h>
#include <pqct/tx_validation.h>
#include <pqct/utxo.h>
#include <primitives/transaction.h>

#include <string>
#include <vector>

namespace pqct {

/** Wrap a prototype PQ CT transaction in the provisional CTransaction v4 container. */
bool WrapPqctTransaction(const PqctTransaction& inner,
                         CMutableTransaction& tx,
                         std::string* error = nullptr);

/** Extract and structurally check a PQ CT payload from a CTransaction v4 wrapper. */
bool ParsePqctCTransaction(const CTransaction& tx,
                           PqctTransaction& inner,
                           std::string* error = nullptr);

/** Validate a CTransaction v4 wrapper with the standalone PQ CT validator. */
bool ValidatePqctCTransaction(const CTransaction& tx,
                              const Hash256& chain_id,
                              const std::vector<PqctSpentOutput>& spent_outputs,
                              std::string* error = nullptr);

/** Validate a v4 wrapper and atomically apply it to a PQ CT UTXO set. */
bool ValidateAndApplyPqctCTransaction(const CTransaction& tx,
                                      const Hash256& chain_id,
                                      PqctUtxoSet& utxo,
                                      std::string* error = nullptr);

} // namespace pqct

#endif // RCPU_PQCT_CTRANSACTION_ADAPTER_H
