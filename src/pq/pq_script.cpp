// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/pq_script.h>

#include <algorithm>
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

namespace {
bool OpcodeToSmallInt(opcodetype opcode, uint8_t& value)
{
    if (opcode < OP_1 || opcode > OP_5) return false;
    value = static_cast<uint8_t>(opcode - OP_1 + 1);
    return true;
}
} // namespace

CScript BuildPQMultisigWitnessScript(uint8_t m, const std::vector<uint256>& hashes)
{
    const uint8_t n = static_cast<uint8_t>(hashes.size());
    if (n == 0 || n > PQ_MULTISIG_MAX_KEYS || m == 0 || m > n) return {};
    CScript script;
    script << int64_t{m};
    for (const uint256& hash : hashes) {
        script << std::vector<unsigned char>(hash.begin(), hash.end());
    }
    script << int64_t{n};
    script << OP_CHECKPQMULTISIG;
    return script;
}

bool ParsePQMultisigWitnessScript(const CScript& script, PQMultisigScript& parsed)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;

    uint8_t m{0};
    if (!script.GetOp(pc, opcode, data) || !OpcodeToSmallInt(opcode, m)) return false;

    std::vector<uint256> hashes;
    while (pc < script.end()) {
        CScript::const_iterator next = pc;
        std::vector<unsigned char> probe;
        if (!script.GetOp(next, opcode, probe)) return false;
        if (opcode == 0x20 && probe.size() == 32) {
            uint256 hash;
            std::copy(probe.begin(), probe.end(), hash.begin());
            hashes.push_back(hash);
            pc = next;
            continue;
        }
        break;
    }

    uint8_t n{0};
    if (!script.GetOp(pc, opcode, data) || !OpcodeToSmallInt(opcode, n)) return false;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_CHECKPQMULTISIG || !data.empty()) return false;
    if (pc != script.end()) return false;
    if (n != hashes.size() || n == 0 || n > PQ_MULTISIG_MAX_KEYS || m == 0 || m > n) return false;
    for (size_t i = 0; i < hashes.size(); ++i) {
        for (size_t j = i + 1; j < hashes.size(); ++j) {
            if (hashes[i] == hashes[j]) return false;
        }
    }
    parsed.m = m;
    parsed.n = n;
    parsed.hashes = std::move(hashes);
    return true;
}

bool IsPQMultisigWitnessScript(const CScript& script)
{
    PQMultisigScript parsed;
    return ParsePQMultisigWitnessScript(script, parsed);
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
        if (opcode == OP_CHECKPQCSIG) {
            ++count;
        } else if (opcode == OP_CHECKPQMULTISIG) {
            count += PQ_MULTISIG_MAX_KEYS;
        }
    }
    return count;
}

} // namespace pq
