// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_CTRANSACTION_WALLET_H
#define RCPU_PQCT_CTRANSACTION_WALLET_H

#include <pqct/note_key.h>
#include <pqct/note_scan.h>
#include <primitives/transaction.h>

#include <string>
#include <vector>

namespace pqct {

/** Extract a CTransaction v4 payload and scan its outputs with a note key. */
bool ScanPqctCTransaction(const CTransaction& tx,
                          const PqctNoteKey& key,
                          std::vector<PqctScannedNote>& found,
                          std::string* error = nullptr);

} // namespace pqct

#endif // RCPU_PQCT_CTRANSACTION_WALLET_H
