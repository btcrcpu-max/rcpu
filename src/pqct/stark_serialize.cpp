// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/stark_serialize.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <utility>

namespace pqct {
namespace {

static constexpr unsigned char MAGIC[8] = {'P', 'Q', 'C', 'T', 'S', 'T', 'K', '1'};

static constexpr size_t MAX_PROOF_BYTES = 8 * 1024 * 1024;
static constexpr size_t MAX_TRACE_LENGTH = size_t{1} << 20;
static constexpr size_t MAX_TRACE_VECTOR = 1024;
static constexpr size_t MAX_SPOT_COUNT = 1024;
static constexpr size_t MAX_PATH_LENGTH = 64;
static constexpr size_t MAX_FRI_ROOTS = 128;
static constexpr size_t MAX_FRI_QUERIES = 4096;
static constexpr size_t MAX_FRI_LAYERS = 128;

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

    void Hash(const Hash256& hash)
    {
        Bytes(hash.data(), hash.size());
    }

    void Field(const Goldilocks& value)
    {
        const auto bytes = value.ToLittleEndian();
        Bytes(bytes.data(), bytes.size());
    }

    void Fields(const std::vector<Goldilocks>& fields)
    {
        U32(static_cast<uint32_t>(fields.size()));
        for (const Goldilocks& field : fields) {
            Field(field);
        }
    }

    void Path(const std::vector<Hash256>& path)
    {
        U32(static_cast<uint32_t>(path.size()));
        for (const Hash256& hash : path) {
            Hash(hash);
        }
    }

    std::vector<unsigned char> Take()
    {
        return std::move(m_data);
    }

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
        std::memcpy(out, m_data + m_offset, len);
        m_offset += len;
        return true;
    }

    bool Hash(Hash256& out)
    {
        return Bytes(out.data(), out.size());
    }

    bool Field(Goldilocks& out)
    {
        if (m_size - m_offset < 8) {
            return false;
        }
        if (!Goldilocks::FromLittleEndian(m_data + m_offset, 8, out)) {
            return false;
        }
        m_offset += 8;
        return true;
    }

    bool Fields(std::vector<Goldilocks>& fields, size_t max_count)
    {
        uint32_t count = 0;
        if (!U32(count) || count > max_count) {
            return false;
        }
        fields.resize(count);
        for (Goldilocks& field : fields) {
            if (!Field(field)) {
                return false;
            }
        }
        return true;
    }

    bool Path(std::vector<Hash256>& path)
    {
        uint32_t count = 0;
        if (!U32(count) || count > MAX_PATH_LENGTH) {
            return false;
        }
        path.resize(count);
        for (Hash256& hash : path) {
            if (!Hash(hash)) {
                return false;
            }
        }
        return true;
    }

    bool AtEnd() const { return m_offset == m_size; }

private:
    const unsigned char* m_data;
    size_t m_size;
    size_t m_offset{0};
};

} // namespace

std::vector<unsigned char> SerializePqctStarkProof(const PqctStarkProof& proof)
{
    Writer writer;
    writer.Bytes(MAGIC, sizeof(MAGIC));
    writer.U32(static_cast<uint32_t>(proof.trace_length));
    writer.Hash(proof.trace_root);
    writer.Hash(proof.quotient_root);
    writer.Hash(proof.l_root);

    writer.U32(static_cast<uint32_t>(proof.spots.size()));
    for (const PqctStarkSpot& spot : proof.spots) {
        writer.U64(static_cast<uint64_t>(spot.index));
        writer.Fields(spot.trace_here);
        writer.Path(spot.trace_here_path);
        writer.Fields(spot.trace_next);
        writer.Path(spot.trace_next_path);
        writer.Field(spot.quotient);
        writer.Path(spot.quotient_path);
        writer.Field(spot.l_value);
        writer.Path(spot.l_path);
    }

    writer.U64(static_cast<uint64_t>(proof.fri.domain_size));
    writer.U64(static_cast<uint64_t>(proof.fri.degree_bound));
    writer.U64(static_cast<uint64_t>(proof.fri.num_queries));
    writer.U32(static_cast<uint32_t>(proof.fri.roots.size()));
    for (const Hash256& root : proof.fri.roots) {
        writer.Hash(root);
    }
    writer.Field(proof.fri.final_value);
    writer.U32(static_cast<uint32_t>(proof.fri.queries.size()));
    for (const FriQueryProof& query : proof.fri.queries) {
        writer.U64(static_cast<uint64_t>(query.index));
        writer.U32(static_cast<uint32_t>(query.layers.size()));
        for (const FriLayerOpening& layer : query.layers) {
            writer.Field(layer.first);
            writer.Field(layer.second);
            writer.Path(layer.first_path);
            writer.Path(layer.second_path);
        }
    }
    return writer.Take();
}

bool DeserializePqctStarkProof(const unsigned char* data, size_t len, PqctStarkProof& proof)
{
    if (data == nullptr || len == 0 || len > MAX_PROOF_BYTES) {
        return false;
    }

    Reader reader(data, len);
    unsigned char magic[sizeof(MAGIC)];
    if (!reader.Bytes(magic, sizeof(magic)) || std::memcmp(magic, MAGIC, sizeof(MAGIC)) != 0) {
        return false;
    }

    PqctStarkProof result;
    uint32_t trace_length = 0;
    if (!reader.U32(trace_length) || trace_length == 0 || trace_length > MAX_TRACE_LENGTH) {
        return false;
    }
    result.trace_length = trace_length;
    if (!reader.Hash(result.trace_root) || !reader.Hash(result.quotient_root) ||
        !reader.Hash(result.l_root)) {
        return false;
    }

    uint32_t spot_count = 0;
    if (!reader.U32(spot_count) || spot_count > MAX_SPOT_COUNT) {
        return false;
    }
    result.spots.resize(spot_count);
    for (PqctStarkSpot& spot : result.spots) {
        uint64_t index = 0;
        if (!reader.U64(index) || index > std::numeric_limits<size_t>::max()) {
            return false;
        }
        spot.index = static_cast<size_t>(index);
        if (!reader.Fields(spot.trace_here, MAX_TRACE_VECTOR) ||
            !reader.Path(spot.trace_here_path) ||
            !reader.Fields(spot.trace_next, MAX_TRACE_VECTOR) ||
            !reader.Path(spot.trace_next_path) ||
            !reader.Field(spot.quotient) ||
            !reader.Path(spot.quotient_path) ||
            !reader.Field(spot.l_value) ||
            !reader.Path(spot.l_path)) {
            return false;
        }
    }

    uint64_t domain_size = 0;
    uint64_t degree_bound = 0;
    uint64_t num_queries = 0;
    if (!reader.U64(domain_size) || !reader.U64(degree_bound) || !reader.U64(num_queries)) {
        return false;
    }
    result.fri.domain_size = domain_size;
    result.fri.degree_bound = degree_bound;
    result.fri.num_queries = num_queries;

    uint32_t root_count = 0;
    if (!reader.U32(root_count) || root_count > MAX_FRI_ROOTS) {
        return false;
    }
    result.fri.roots.resize(root_count);
    for (Hash256& root : result.fri.roots) {
        if (!reader.Hash(root)) {
            return false;
        }
    }
    if (!reader.Field(result.fri.final_value)) {
        return false;
    }

    uint32_t query_count = 0;
    if (!reader.U32(query_count) || query_count > MAX_FRI_QUERIES) {
        return false;
    }
    result.fri.queries.resize(query_count);
    for (FriQueryProof& query : result.fri.queries) {
        uint64_t index = 0;
        if (!reader.U64(index) || index > std::numeric_limits<size_t>::max()) {
            return false;
        }
        query.index = static_cast<size_t>(index);

        uint32_t layer_count = 0;
        if (!reader.U32(layer_count) || layer_count > MAX_FRI_LAYERS) {
            return false;
        }
        query.layers.resize(layer_count);
        for (FriLayerOpening& layer : query.layers) {
            if (!reader.Field(layer.first) || !reader.Field(layer.second) ||
                !reader.Path(layer.first_path) || !reader.Path(layer.second_path)) {
                return false;
            }
        }
    }

    if (!reader.AtEnd()) {
        return false;
    }
    proof = std::move(result);
    return true;
}

} // namespace pqct
