// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/pq_script.h>

#include <script/script.h>

namespace pq {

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

} // namespace pq
