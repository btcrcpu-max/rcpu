// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/pq_script.h>

#include <crypto/sha256.h>
#include <pq/mldsa65/mldsa65.h>
#include <script/script.h>
#include <uint256.h>

namespace pq {

CScript BuildPQWitnessScript(Span<const unsigned char> pubkey)
{
    if (pubkey.size() != MLDSA65_PUBKEY_SIZE) {
        return {};
    }
    uint256 pubkey_hash;
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(pubkey_hash.begin());
    return CScript() << std::vector<unsigned char>(pubkey_hash.begin(), pubkey_hash.end())
                     << OP_CHECKPQCSIG;
}

bool IsPQWitnessScript(const CScript& script)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;

    // <32-byte pubkey hash>
    if (!script.GetOp(pc, opcode, data) || opcode != 0x20 || data.size() != 32) {
        return false;
    }
    // OP_CHECKPQCSIG
    if (!script.GetOp(pc, opcode, data) || opcode != OP_CHECKPQCSIG || !data.empty()) {
        return false;
    }
    return pc == script.end();
}

size_t CountPQCheckOpcodes(const CScript& script)
{
    size_t count{0};
    CScript::const_iterator pc = script.begin();
    while (pc < script.end()) {
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!script.GetOp(pc, opcode, data)) {
            // A malformed script cannot execute the opcode; stop scanning.
            break;
        }
        if (opcode == OP_CHECKPQCSIG) ++count;
    }
    return count;
}

} // namespace pq
