// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/note_scan.h>

#include <pq/mlkem768/mlkem768.h>
#include <pqct/address.h>

namespace pqct {

std::vector<PqctScannedNote> ScanPqctNotes(Span<const unsigned char> secret_key,
                                           const std::vector<PqctTxOutput>& outputs)
{
    std::vector<PqctScannedNote> found;
    if (secret_key.size() != pq::MLKEM768_SECRETKEY_SIZE) {
        return found;
    }
    for (size_t i = 0; i < outputs.size(); ++i) {
        if (outputs[i].note.size() != PQCT_NOTE_CIPHERTEXT_SIZE) {
            continue;
        }
        PqctNote note;
        if (DecryptPqctNote(
                secret_key, outputs[i].commitment,
                Span<const unsigned char>{outputs[i].note.data(), outputs[i].note.size()},
                note)) {
            PqctScannedNote scanned;
            scanned.output_index = i;
            scanned.note = note;
            found.push_back(scanned);
        }
    }
    return found;
}

std::vector<PqctScannedNote> ScanPqctNotes(const PqctNoteKey& key,
                                           const std::vector<PqctTxOutput>& outputs)
{
    std::vector<PqctScannedNote> found;
    if (!IsValidPqctNoteKey(key)) {
        return found;
    }
    for (size_t i = 0; i < outputs.size(); ++i) {
        PqctAddress address;
        if (!ParsePqctScriptPubKey(outputs[i].script_pubkey.data(),
                                   outputs[i].script_pubkey.size(), address) ||
            address.note_public_key != key.public_key ||
            outputs[i].note.size() != PQCT_NOTE_CIPHERTEXT_SIZE) {
            continue;
        }
        PqctNote note;
        if (DecryptPqctNote(
                Span<const unsigned char>{key.secret_key.data(), key.secret_key.size()},
                outputs[i].commitment,
                Span<const unsigned char>{outputs[i].note.data(), outputs[i].note.size()},
                note)) {
            PqctScannedNote scanned;
            scanned.output_index = i;
            scanned.note = note;
            found.push_back(scanned);
        }
    }
    return found;
}

} // namespace pqct
