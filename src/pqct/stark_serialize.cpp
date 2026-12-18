// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/stark_serialize.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <utility>

namespace pqct {
namespace {

static constexpr unsigned char MAGIC[8] = {'P', 'Q', 'C', 'T', 'S', 'T', 'K', '4'};
static constexpr unsigned char MAGIC_V5[8] = {'P', 'Q', 'C', 'T', 'S', 'T', 'K', '5'};

static constexpr size_t MAX_PROOF_BYTES = 8 * 1024 * 1024;
static constexpr size_t MAX_UNIQUE_HASHES = MAX_PROOF_BYTES / 32;
static constexpr size_t MAX_TRACE_LENGTH = size_t{1} << 20;
static constexpr size_t MAX_TRACE_VECTOR = 1024;
static constexpr size_t MAX_STARK_QUERY_COUNT = 1024;
static constexpr size_t MAX_PATH_LENGTH = 64;
static constexpr size_t MAX_FRI_ROOTS = 128;
static constexpr size_t MAX_FRI_FINAL_LAYER = STARK_FRI_FINAL_LAYER_SIZE;
static constexpr size_t MAX_FRI_QUERIES = 4096;
static constexpr size_t MAX_FRI_LAYERS = 128;

struct HashTable {
    std::vector<Hash256> hashes;
    std::map<Hash256, uint32_t> index;

    void Intern(const Hash256& hash)
    {
        if (index.find(hash) != index.end()) return;
        const uint32_t id = static_cast<uint32_t>(hashes.size());
        hashes.push_back(hash);
        index.emplace(hash, id);
    }
};

class Writer
{
public:
    explicit Writer(const std::map<Hash256, uint32_t>& index) : m_index(index) {}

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

    void HashRef(const Hash256& hash)
    {
        const auto it = m_index.find(hash);
        if (it == m_index.end()) {
            assert(false);
            U32(0);
            return;
        }
        U32(it->second);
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
            HashRef(hash);
        }
    }

    std::vector<unsigned char> Take()
    {
        return std::move(m_data);
    }

private:
    std::vector<unsigned char> m_data;
    const std::map<Hash256, uint32_t>& m_index;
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

    bool HashRef(Hash256& out)
    {
        uint32_t index = 0;
        if (!U32(index) || index >= m_hashes.size() || index > m_next_new) {
            return false;
        }
        if (index == m_next_new) {
            ++m_next_new;
        }
        out = m_hashes[index];
        return true;
    }

    void SetHashes(std::vector<Hash256>&& hashes)
    {
        m_hashes = std::move(hashes);
        m_next_new = 0;
    }

    bool AllHashesUsed() const
    {
        return m_next_new == m_hashes.size();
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
            if (!HashRef(hash)) {
                return false;
            }
        }
        return true;
    }

    bool AtEnd() const { return m_offset == m_size; }
    size_t Remaining() const { return m_size - m_offset; }

private:
    const unsigned char* m_data;
    size_t m_size;
    size_t m_offset{0};
    std::vector<Hash256> m_hashes;
    uint32_t m_next_new{0};
};

void CollectPathHashes(const std::vector<Hash256>& path, HashTable& table)
{
    for (const Hash256& hash : path) {
        table.Intern(hash);
    }
}

void CollectHashes(const PqctStarkProof& proof, HashTable& table)
{
    table.Intern(proof.trace_root);
    table.Intern(proof.quotient_root);
    table.Intern(proof.l_root);
    for (const PqctStarkQuery& query : proof.queries) {
        CollectPathHashes(query.trace_here_path, table);
        CollectPathHashes(query.trace_next_path, table);
        CollectPathHashes(query.quotient_path, table);
    }
    for (const Hash256& root : proof.fri.roots) {
        table.Intern(root);
    }
    table.Intern(proof.fri.final_root);
    for (const FriQueryProof& query : proof.fri.queries) {
        for (const FriLayerOpening& layer : query.layers) {
            CollectPathHashes(layer.first_path, table);
            CollectPathHashes(layer.second_path, table);
        }
    }
}

} // namespace

std::vector<unsigned char> SerializePqctStarkProof(const PqctStarkProof& proof)
{
    HashTable table;
    CollectHashes(proof, table);
    if (table.hashes.size() > MAX_UNIQUE_HASHES ||
        table.hashes.size() > std::numeric_limits<uint32_t>::max()) {
        return {};
    }

    Writer writer(table.index);
    writer.Bytes(MAGIC, sizeof(MAGIC));
    writer.U32(static_cast<uint32_t>(proof.trace_length));
    writer.U32(static_cast<uint32_t>(table.hashes.size()));
    for (const Hash256& hash : table.hashes) {
        writer.Hash(hash);
    }
    writer.HashRef(proof.trace_root);
    writer.HashRef(proof.quotient_root);
    writer.HashRef(proof.l_root);

    writer.U32(static_cast<uint32_t>(proof.queries.size()));
    for (const PqctStarkQuery& query : proof.queries) {
        writer.U64(static_cast<uint64_t>(query.index));
        writer.Fields(query.trace_here);
        writer.Path(query.trace_here_path);
        writer.Fields(query.trace_next);
        writer.Path(query.trace_next_path);
        writer.Field(query.quotient);
        writer.Path(query.quotient_path);
    }

    writer.U64(static_cast<uint64_t>(proof.fri.domain_size));
    writer.U64(static_cast<uint64_t>(proof.fri.degree_bound));
    writer.U64(static_cast<uint64_t>(proof.fri.num_queries));
    writer.U32(static_cast<uint32_t>(proof.fri.roots.size()));
    for (const Hash256& root : proof.fri.roots) {
        writer.HashRef(root);
    }
    writer.HashRef(proof.fri.final_root);
    writer.Field(proof.fri.final_value);
    writer.U32(static_cast<uint32_t>(proof.fri.final_layer.size()));
    for (const Goldilocks& value : proof.fri.final_layer) {
        writer.Field(value);
    }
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

    uint32_t unique_hash_count = 0;
    if (!reader.U32(unique_hash_count) || unique_hash_count > MAX_UNIQUE_HASHES ||
        unique_hash_count > reader.Remaining() / sizeof(Hash256)) {
        return false;
    }
    std::vector<Hash256> hashes(unique_hash_count);
    std::set<Hash256> seen_hashes;
    for (Hash256& hash : hashes) {
        if (!reader.Hash(hash) || !seen_hashes.insert(hash).second) {
            return false;
        }
    }
    reader.SetHashes(std::move(hashes));

    if (!reader.HashRef(result.trace_root) || !reader.HashRef(result.quotient_root) ||
        !reader.HashRef(result.l_root)) {
        return false;
    }

    uint32_t stark_query_count = 0;
    if (!reader.U32(stark_query_count) || stark_query_count > MAX_STARK_QUERY_COUNT ||
        stark_query_count > reader.Remaining() / 8) {
        return false;
    }
    result.queries.resize(stark_query_count);
    for (PqctStarkQuery& query : result.queries) {
        uint64_t index = 0;
        if (!reader.U64(index) || index > std::numeric_limits<size_t>::max()) {
            return false;
        }
        query.index = static_cast<size_t>(index);
        if (!reader.Fields(query.trace_here, MAX_TRACE_VECTOR) ||
            !reader.Path(query.trace_here_path) ||
            !reader.Fields(query.trace_next, MAX_TRACE_VECTOR) ||
            !reader.Path(query.trace_next_path) ||
            !reader.Field(query.quotient) ||
            !reader.Path(query.quotient_path)) {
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
    if (!reader.U32(root_count) || root_count > MAX_FRI_ROOTS ||
        root_count > reader.Remaining() / 4) {
        return false;
    }
    result.fri.roots.resize(root_count);
    for (Hash256& root : result.fri.roots) {
        if (!reader.HashRef(root)) {
            return false;
        }
    }
    if (!reader.HashRef(result.fri.final_root) ||
        !reader.Field(result.fri.final_value)) {
        return false;
    }
    uint32_t final_layer_count = 0;
    if (!reader.U32(final_layer_count) || final_layer_count > MAX_FRI_FINAL_LAYER ||
        final_layer_count > reader.Remaining() / 8) {
        return false;
    }
    result.fri.final_layer.resize(final_layer_count);
    for (Goldilocks& value : result.fri.final_layer) {
        if (!reader.Field(value)) {
            return false;
        }
    }

    uint32_t query_count = 0;
    if (!reader.U32(query_count) || query_count > MAX_FRI_QUERIES ||
        query_count > reader.Remaining() / 12) {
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

    if (!reader.AtEnd() || !reader.AllHashesUsed()) {
        return false;
    }
    proof = std::move(result);
    return true;
}

std::vector<unsigned char> SerializePqctStarkProofV5(const PqctStarkProofV5& proof)
{
    const std::vector<unsigned char> first = SerializePqctStarkProof(proof.first);
    const std::vector<unsigned char> second = SerializePqctStarkProof(proof.second);
    std::vector<unsigned char> out(MAGIC_V5, MAGIC_V5 + sizeof(MAGIC_V5));
    auto append_u64 = [&out](uint64_t value) {
        for (size_t i = 0; i < 8; ++i) {
            out.push_back(static_cast<unsigned char>((value >> (8 * i)) & 0xFF));
        }
    };
    append_u64(first.size());
    out.insert(out.end(), first.begin(), first.end());
    append_u64(second.size());
    out.insert(out.end(), second.begin(), second.end());
    return out;
}

bool DeserializePqctStarkProofV5(const unsigned char* data, size_t len, PqctStarkProofV5& proof)
{
    if (data == nullptr || len < sizeof(MAGIC_V5) + 16 || len > MAX_PROOF_BYTES ||
        std::memcmp(data, MAGIC_V5, sizeof(MAGIC_V5)) != 0) {
        return false;
    }
    size_t pos = sizeof(MAGIC_V5);
    auto read_u64 = [&data, &len, &pos](uint64_t& value) {
        if (pos > len || len - pos < 8) {
            return false;
        }
        value = 0;
        for (size_t i = 0; i < 8; ++i) {
            value |= static_cast<uint64_t>(data[pos + i]) << (8 * i);
        }
        pos += 8;
        return true;
    };
    uint64_t first_len = 0;
    uint64_t second_len = 0;
    if (!read_u64(first_len) || first_len == 0 || first_len > MAX_PROOF_BYTES ||
        first_len > len - pos) {
        return false;
    }
    const size_t second_offset = pos + static_cast<size_t>(first_len);
    if (second_offset > len) {
        return false;
    }
    pos = second_offset;
    if (!read_u64(second_len) || second_len == 0 || second_len > MAX_PROOF_BYTES ||
        second_len > len - pos || pos + static_cast<size_t>(second_len) != len) {
        return false;
    }
    PqctStarkProofV5 result;
    if (!DeserializePqctStarkProof(data + sizeof(MAGIC_V5) + 8,
                                   static_cast<size_t>(first_len), result.first) ||
        !DeserializePqctStarkProof(data + second_offset + 8,
                                   static_cast<size_t>(second_len), result.second)) {
        return false;
    }
    proof = std::move(result);
    return true;
}

} // namespace pqct
