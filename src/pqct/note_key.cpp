// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/note_key.h>

#include <pq/mlkem768/mlkem768.h>

namespace pqct {

bool GeneratePqctNoteKey(PqctNoteKey& key)
{
    key.public_key.clear();
    key.secret_key.clear();
    return pq::MLKEM768KeyPair(key.public_key, key.secret_key);
}

bool GeneratePqctNoteKeyFromSeed(PqctNoteKey& key, Span<const unsigned char> seed)
{
    key.public_key.clear();
    key.secret_key.clear();
    return pq::MLKEM768KeyPairFromSeed(key.public_key, key.secret_key, seed);
}

bool IsValidPqctNoteKey(const PqctNoteKey& key)
{
    return key.public_key.size() == pq::MLKEM768_PUBKEY_SIZE &&
           key.secret_key.size() == pq::MLKEM768_SECRETKEY_SIZE;
}

} // namespace pqct
