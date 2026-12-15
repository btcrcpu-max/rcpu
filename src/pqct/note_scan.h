// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_NOTE_SCAN_H
#define RCPU_PQCT_NOTE_SCAN_H

#include <pqct/note.h>
#include <pqct/note_key.h>
#include <pqct/tx_context.h>

#include <span.h>

#include <cstddef>
#include <vector>

namespace pqct {

struct PqctScannedNote {
    size_t output_index{0};
    PqctNote note;
};

/**
 * Trial-decrypt every output note with one ML-KEM-768 secret key.
 * Outputs whose notes are malformed or not for this key are skipped.
 */
std::vector<PqctScannedNote> ScanPqctNotes(Span<const unsigned char> secret_key,
                                           const std::vector<PqctTxOutput>& outputs);

/**
 * Convenience overload using a generated note key. It first parses the v2
 * output script and skips outputs whose script note key differs from this
 * key's public key, avoiding unnecessary ML-KEM decapsulation.
 */
std::vector<PqctScannedNote> ScanPqctNotes(const PqctNoteKey& key,
                                           const std::vector<PqctTxOutput>& outputs);

} // namespace pqct

#endif // RCPU_PQCT_NOTE_SCAN_H
