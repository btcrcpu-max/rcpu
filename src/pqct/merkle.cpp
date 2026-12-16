// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/merkle.h>

#include <crypto/sha256.h>

#include <cassert>
#include <utility>

namespace pqct {
namespace {

void WriteU64LE(CSHA256& hasher, uint64_t value)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < 8; ++i) {
        bytes[i] = static_cast<unsigned char>((value >> (8 * i)) & 0xFF);
    }
    hasher.Write(bytes, sizeof(bytes));
}

} // namespace

Hash256 Sha256(const unsigned char* data, size_t len)
{
    CSHA256 hasher;
    if (len != 0) {
        hasher.Write(data, len);
    }
    Hash256 digest;
    hasher.Finalize(digest.data());
    return digest;
}

Hash256 HashLeaf(const std::vector<Goldilocks>& values, uint64_t domain)
{
    CSHA256 hasher;
    const unsigned char leaf_tag = 0x00;
    hasher.Write(&leaf_tag, 1);
    WriteU64LE(hasher, domain);
    WriteU64LE(hasher, static_cast<uint64_t>(values.size()));
    for (const Goldilocks& value : values) {
        const auto bytes = value.ToLittleEndian();
        hasher.Write(bytes.data(), bytes.size());
    }
    Hash256 digest;
    hasher.Finalize(digest.data());
    return digest;
}

Hash256 HashNode(const Hash256& left, const Hash256& right)
{
    CSHA256 hasher;
    const unsigned char node_tag = 0x01;
    hasher.Write(&node_tag, 1);
    hasher.Write(left.data(), left.size());
    hasher.Write(right.data(), right.size());
    Hash256 digest;
    hasher.Finalize(digest.data());
    return digest;
}

MerkleTree::MerkleTree(std::vector<Hash256> leaves)
{
    assert(!leaves.empty());
    m_layers.push_back(std::move(leaves));
    while (m_layers.back().size() > 1) {
        const std::vector<Hash256>& layer = m_layers.back();
        std::vector<Hash256> parents;
        parents.reserve((layer.size() + 1) / 2);
        for (size_t i = 0; i < layer.size(); i += 2) {
            const Hash256& left = layer[i];
            const Hash256& right = (i + 1 < layer.size()) ? layer[i + 1] : layer[i];
            parents.push_back(HashNode(left, right));
        }
        m_layers.push_back(std::move(parents));
    }
}

const Hash256& MerkleTree::Root() const
{
    return m_layers.back()[0];
}

size_t MerkleTree::Size() const
{
    return m_layers[0].size();
}

size_t MerkleTree::Depth() const
{
    return m_layers.size() - 1;
}

bool MerkleTree::Open(size_t index, std::vector<Hash256>& path) const
{
    if (index >= m_layers[0].size()) {
        return false;
    }
    path.clear();
    path.reserve(Depth());
    for (size_t level = 0; level + 1 < m_layers.size(); ++level) {
        const std::vector<Hash256>& layer = m_layers[level];
        size_t sibling = index ^ 1;
        if (sibling >= layer.size()) {
            sibling = index;
        }
        path.push_back(layer[sibling]);
        index >>= 1;
    }
    return true;
}

bool MerkleTree::Verify(const Hash256& root, size_t index, const Hash256& leaf,
                        const std::vector<Hash256>& path)
{
    Hash256 current = leaf;
    for (const Hash256& sibling : path) {
        if ((index & 1) != 0) {
            current = HashNode(sibling, current);
        } else {
            current = HashNode(current, sibling);
        }
        index >>= 1;
    }
    return index == 0 && current == root;
}

} // namespace pqct
