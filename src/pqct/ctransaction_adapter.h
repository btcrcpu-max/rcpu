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

/**
 * Convert the field-level CTransaction v4 wire form to the internal
 * PqctTransaction type used by the standalone proof validator. An unsigned
 * transaction (empty witness stacks) is accepted for wallet scanning, but the
 * validator later requires signatures; consensus checks the witness shape
 * separately.
 */
bool ConvertPqctTransaction(const CTransaction& tx,
                            PqctTransaction& inner,
                            std::string* error = nullptr);

/** Build the field-level CTransaction v4 wire form from a PqctTransaction. */
bool ConvertPqctTransaction(const PqctTransaction& inner,
                            CMutableTransaction& tx,
                            std::string* error = nullptr);

/** Validate a CTransaction v4 against spent CTxOuts in input order. */
bool ValidatePqctCTransaction(const CTransaction& tx,
                              const Hash256& chain_id,
                              const std::vector<CTxOut>& spent_outputs,
                              std::string* error = nullptr,
                              bool use_v5 = false);

/** Validate a CTransaction v4 against explicitly listed spent outputs. */
bool ValidatePqctCTransaction(const CTransaction& tx,
                              const Hash256& chain_id,
                              const std::vector<PqctSpentOutput>& spent_outputs,
                              std::string* error = nullptr,
                              bool use_v5 = false);

/** Validate a v4 transaction and atomically apply it to a PQ CT UTXO set. */
bool ValidateAndApplyPqctCTransaction(const CTransaction& tx,
                                      const Hash256& chain_id,
                                      PqctUtxoSet& utxo,
                                      std::string* error = nullptr,
                                      bool use_v5 = false);

} // namespace pqct

#endif // RCPU_PQCT_CTRANSACTION_ADAPTER_H
