// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/tx_context.h>

#include <crypto/sha256.h>

namespace pqct {
namespace {

static constexpr unsigned char CONTEXT_DOMAIN[] = "RCPU-PQCT-CTX-v1";
static constexpr unsigned char PROOF_DOMAIN[] = "RCPU-PQCT-PROOF-v1";
static constexpr unsigned char SIGNATURE_DOMAIN[] = "RCPU-PQCT-SIG-v1";

void WriteU32(CSHA256& hasher, uint32_t value)
{
    unsigned char bytes[4];
    for (size_t i = 0; i < 4; ++i) {
        bytes[i] = static_cast<unsigned char>((value >> (8 * i)) & 0xFF);
    }
    hasher.Write(bytes, sizeof(bytes));
}

void WriteU64(CSHA256& hasher, uint64_t value)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < 8; ++i) {
        bytes[i] = static_cast<unsigned char>((value >> (8 * i)) & 0xFF);
    }
    hasher.Write(bytes, sizeof(bytes));
}

Hash256 Finish(CSHA256& hasher)
{
    Hash256 digest;
    hasher.Finalize(digest.data());
    return digest;
}

} // namespace

Hash256 ComputePqctContextDigest(const PqctTxContext& context)
{
    CSHA256 hasher;
    hasher.Write(CONTEXT_DOMAIN, sizeof(CONTEXT_DOMAIN) - 1);
    WriteU32(hasher, context.version);
    hasher.Write(context.chain_id.data(), context.chain_id.size());
    WriteU32(hasher, context.lock_time);
    WriteU32(hasher, static_cast<uint32_t>(context.inputs.size()));
    for (const PqctInputRef& input : context.inputs) {
        hasher.Write(input.outpoint.txid.data(), input.outpoint.txid.size());
        WriteU32(hasher, input.outpoint.vout);
        WriteU32(hasher, input.sequence);
    }
    WriteU32(hasher, static_cast<uint32_t>(context.outputs.size()));
    for (const PqctTxOutput& output : context.outputs) {
        const auto commitment = output.commitment.Serialize();
        hasher.Write(commitment.data(), commitment.size());
        WriteU32(hasher, static_cast<uint32_t>(output.script_pubkey.size()));
        if (!output.script_pubkey.empty()) {
            hasher.Write(output.script_pubkey.data(), output.script_pubkey.size());
        }
        WriteU32(hasher, static_cast<uint32_t>(output.note.size()));
        if (!output.note.empty()) {
            hasher.Write(output.note.data(), output.note.size());
        }
    }
    WriteU64(hasher, context.fee);
    return Finish(hasher);
}

Hash256 ComputePqctProofHash(const unsigned char* data, size_t len)
{
    CSHA256 hasher;
    hasher.Write(PROOF_DOMAIN, sizeof(PROOF_DOMAIN) - 1);
    WriteU64(hasher, static_cast<uint64_t>(len));
    if (len != 0) {
        hasher.Write(data, len);
    }
    return Finish(hasher);
}

Hash256 ComputePqctProofHash(const std::vector<unsigned char>& proof_bytes)
{
    return ComputePqctProofHash(proof_bytes.data(), proof_bytes.size());
}

Hash256 ComputePqctSignatureHash(const Hash256& context_digest,
                                 const Hash256& proof_hash,
                                 uint32_t input_index)
{
    CSHA256 hasher;
    hasher.Write(SIGNATURE_DOMAIN, sizeof(SIGNATURE_DOMAIN) - 1);
    hasher.Write(context_digest.data(), context_digest.size());
    hasher.Write(proof_hash.data(), proof_hash.size());
    WriteU32(hasher, input_index);
    return Finish(hasher);
}

bool PqctContextMatchesStatement(const PqctTxContext& context,
                                 const PqctStatement& statement)
{
    if (context.version != PQCT_TX_VERSION &&
        context.version != PQCT_V5_TX_VERSION) {
        return false;
    }
    if (context.inputs.size() != statement.inputs.size()) {
        return false;
    }
    if (context.outputs.size() != statement.outputs.size()) {
        return false;
    }
    for (size_t i = 0; i < context.outputs.size(); ++i) {
        if (context.outputs[i].commitment != statement.outputs[i]) {
            return false;
        }
    }
    return context.fee == statement.fee;
}

} // namespace pqct
