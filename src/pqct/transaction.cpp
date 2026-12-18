// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/transaction.h>

#include <crypto/sha256.h>

#include <cstring>
#include <limits>
#include <utility>

namespace pqct {
namespace {

static constexpr unsigned char MAGIC[8] = {'P', 'Q', 'C', 'T', 'T', 'X', '0', '2'};
static constexpr unsigned char TXID_DOMAIN[] = "RCPU-PQCT-TXID-v1";

class Writer
{
public:
    void U32(uint32_t value)
    {
        for (size_t i = 0; i < 4; ++i) {
            m_data.push_back(static_cast<unsigned char>((value >> (8 * i)) & 0xFF));
        }
    }

    void U64(uint64_t value)
    {
        for (size_t i = 0; i < 8; ++i) {
            m_data.push_back(static_cast<unsigned char>((value >> (8 * i)) & 0xFF));
        }
    }

    void Bytes(const unsigned char* data, size_t len)
    {
        m_data.insert(m_data.end(), data, data + len);
    }

    void Blob(const std::vector<unsigned char>& blob)
    {
        U32(static_cast<uint32_t>(blob.size()));
        if (!blob.empty()) {
            Bytes(blob.data(), blob.size());
        }
    }

    std::vector<unsigned char> Take() { return std::move(m_data); }

private:
    std::vector<unsigned char> m_data;
};

class Reader
{
public:
    Reader(const unsigned char* data, size_t size) : m_data(data), m_size(size) {}

    bool U32(uint32_t& out)
    {
        if (m_size - m_offset < 4) {
            return false;
        }
        out = 0;
        for (size_t i = 0; i < 4; ++i) {
            out |= static_cast<uint32_t>(m_data[m_offset + i]) << (8 * i);
        }
        m_offset += 4;
        return true;
    }

    bool U64(uint64_t& out)
    {
        if (m_size - m_offset < 8) {
            return false;
        }
        out = 0;
        for (size_t i = 0; i < 8; ++i) {
            out |= static_cast<uint64_t>(m_data[m_offset + i]) << (8 * i);
        }
        m_offset += 8;
        return true;
    }

    bool Bytes(unsigned char* out, size_t len)
    {
        if (m_size - m_offset < len) {
            return false;
        }
        if (len != 0) {
            std::memcpy(out, m_data + m_offset, len);
        }
        m_offset += len;
        return true;
    }

    bool Blob(std::vector<unsigned char>& blob, size_t max_len)
    {
        uint32_t len = 0;
        if (!U32(len) || len > max_len) {
            return false;
        }
        blob.resize(len);
        return Bytes(blob.data(), len);
    }

    bool AtEnd() const { return m_offset == m_size; }

private:
    const unsigned char* m_data;
    size_t m_size;
    size_t m_offset{0};
};

} // namespace

PqctTxContext BuildPqctTxContext(const PqctTransaction& tx, const Hash256& chain_id)
{
    PqctTxContext context;
    context.version = tx.version;
    context.chain_id = chain_id;
    context.lock_time = tx.lock_time;
    context.fee = tx.fee;
    context.inputs.reserve(tx.inputs.size());
    for (const PqctTxInput& input : tx.inputs) {
        PqctInputRef reference;
        reference.outpoint = input.outpoint;
        reference.sequence = input.sequence;
        context.inputs.push_back(reference);
    }
    context.outputs = tx.outputs;
    return context;
}

Hash256 ComputePqctTransactionSignatureHash(const PqctTransaction& tx,
                                            const Hash256& chain_id,
                                            uint32_t input_index)
{
    const PqctTxContext context = BuildPqctTxContext(tx, chain_id);
    const Hash256 context_digest = ComputePqctContextDigest(context);
    const Hash256 proof_hash = ComputePqctProofHash(tx.proof);
    return ComputePqctSignatureHash(context_digest, proof_hash, input_index);
}

bool IsPqctTransactionValidShape(const PqctTransaction& tx)
{
    if (tx.version != PQCT_TX_VERSION && tx.version != PQCT_V5_TX_VERSION) {
        return false;
    }
    if (tx.inputs.empty() || tx.outputs.empty()) {
        return false;
    }
    if (tx.inputs.size() > PQCT_MAX_INPUTS || tx.outputs.size() > PQCT_MAX_OUTPUTS) {
        return false;
    }
    if (tx.fee >= PQCT_MAX_FEE) {
        return false;
    }
    for (const PqctTxInput& input : tx.inputs) {
        if (input.signature.size() != 0 &&
            input.signature.size() != PQCT_MAX_TX_SIGNATURE_BYTES) {
            return false;
        }
        if (input.public_key.size() != 0 &&
            input.public_key.size() != PQCT_MAX_TX_PUBLIC_KEY_BYTES) {
            return false;
        }
    }
    for (const PqctTxOutput& output : tx.outputs) {
        if (output.script_pubkey.size() > PQCT_MAX_TX_SCRIPT_BYTES ||
            output.note.size() > PQCT_MAX_TX_NOTE_BYTES) {
            return false;
        }
    }
    return tx.proof.size() <= PQCT_MAX_TX_PROOF_BYTES;
}

std::vector<unsigned char> SerializePqctTransaction(const PqctTransaction& tx)
{
    if (!IsPqctTransactionValidShape(tx)) {
        return {};
    }

    Writer writer;
    writer.Bytes(MAGIC, sizeof(MAGIC));
    writer.U32(tx.version);
    writer.U32(tx.lock_time);
    writer.U32(static_cast<uint32_t>(tx.inputs.size()));
    for (const PqctTxInput& input : tx.inputs) {
        writer.Bytes(input.outpoint.txid.data(), input.outpoint.txid.size());
        writer.U32(input.outpoint.vout);
        writer.U32(input.sequence);
        writer.Blob(input.signature);
        writer.Blob(input.public_key);
    }
    writer.U32(static_cast<uint32_t>(tx.outputs.size()));
    for (const PqctTxOutput& output : tx.outputs) {
        const auto commitment = output.commitment.Serialize();
        writer.Bytes(commitment.data(), commitment.size());
        writer.Blob(output.script_pubkey);
        writer.Blob(output.note);
        if (tx.version == PQCT_V5_TX_VERSION) {
            const unsigned char marker = output.transparent_amount.has_value() ? 1 : 0;
            writer.Bytes(&marker, 1);
            if (marker != 0) {
                writer.U64(*output.transparent_amount);
            }
        }
    }
    writer.U64(tx.fee);
    writer.Blob(tx.proof);
    return writer.Take();
}

Hash256 ComputePqctTransactionId(const PqctTransaction& tx)
{
    const std::vector<unsigned char> encoded = SerializePqctTransaction(tx);
    if (encoded.empty()) {
        return {};
    }
    CSHA256 hasher;
    hasher.Write(TXID_DOMAIN, sizeof(TXID_DOMAIN) - 1);
    hasher.Write(encoded.data(), encoded.size());
    Hash256 txid{};
    hasher.Finalize(txid.data());
    return txid;
}

bool DeserializePqctTransaction(const unsigned char* data,
                                size_t len,
                                PqctTransaction& tx)
{
    if (data == nullptr || len == 0 || len > PQCT_MAX_TX_BYTES) {
        return false;
    }

    Reader reader(data, len);
    unsigned char magic[sizeof(MAGIC)];
    if (!reader.Bytes(magic, sizeof(magic)) || std::memcmp(magic, MAGIC, sizeof(MAGIC)) != 0) {
        return false;
    }

    PqctTransaction result;
    if (!reader.U32(result.version) ||
        (result.version != PQCT_TX_VERSION && result.version != PQCT_V5_TX_VERSION) ||
        !reader.U32(result.lock_time)) {
        return false;
    }

    uint32_t input_count = 0;
    if (!reader.U32(input_count) || input_count > PQCT_MAX_INPUTS) {
        return false;
    }
    result.inputs.resize(input_count);
    for (PqctTxInput& input : result.inputs) {
        if (!reader.Bytes(input.outpoint.txid.data(), input.outpoint.txid.size()) ||
            !reader.U32(input.outpoint.vout) ||
            !reader.U32(input.sequence) ||
            !reader.Blob(input.signature, PQCT_MAX_TX_SIGNATURE_BYTES) ||
            (input.signature.size() != 0 &&
             input.signature.size() != PQCT_MAX_TX_SIGNATURE_BYTES) ||
            !reader.Blob(input.public_key, PQCT_MAX_TX_PUBLIC_KEY_BYTES) ||
            (input.public_key.size() != 0 &&
             input.public_key.size() != PQCT_MAX_TX_PUBLIC_KEY_BYTES)) {
            return false;
        }
    }

    uint32_t output_count = 0;
    if (!reader.U32(output_count) || output_count > PQCT_MAX_OUTPUTS) {
        return false;
    }
    result.outputs.resize(output_count);
    for (PqctTxOutput& output : result.outputs) {
        unsigned char commitment[PQCT_COMMITMENT_BYTES];
        if (!reader.Bytes(commitment, sizeof(commitment)) ||
            !Commitment::Deserialize(commitment, sizeof(commitment), output.commitment) ||
            !reader.Blob(output.script_pubkey, PQCT_MAX_TX_SCRIPT_BYTES) ||
            !reader.Blob(output.note, PQCT_MAX_TX_NOTE_BYTES)) {
            return false;
        }
        if (result.version == PQCT_V5_TX_VERSION) {
            unsigned char marker = 0;
            if (!reader.Bytes(&marker, 1) || marker > 1) {
                return false;
            }
            if (marker != 0) {
                uint64_t amount = 0;
                if (!reader.U64(amount) || amount == 0 || amount >= PQCT_MAX_AMOUNT) {
                    return false;
                }
                output.transparent_amount = amount;
            }
        }
    }

    if (!reader.U64(result.fee) ||
        !reader.Blob(result.proof, PQCT_MAX_TX_PROOF_BYTES) ||
        !reader.AtEnd()) {
        return false;
    }
    tx = std::move(result);
    return true;
}

} // namespace pqct
