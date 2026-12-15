// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/ctransaction_wallet.h>

#include <pqct/ctransaction_adapter.h>

#include <utility>

namespace pqct {

bool ScanPqctCTransaction(const CTransaction& tx,
                          const PqctNoteKey& key,
                          std::vector<PqctScannedNote>& found,
                          std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    PqctTransaction inner;
    if (!ConvertPqctTransaction(tx, inner, error)) {
        return false;
    }
    found = ScanPqctNotes(key, inner.outputs);
    return true;
}

} // namespace pqct
